"""
Rollback of the LATEST imported delta (one transaction):

- NVD: every CVE revision the bundle made current is replaced by its previous revision (re-normalised
  from the stored raw record); CVEs the bundle introduced are removed. The rolled-back revisions stay
  in history, marked rolled_back.
- KEV: entries the bundle added/updated/removed are restored from KEV history.
- Coverage: the bundle's interval is deactivated; provider state returns to the previous bundle's.
- EPSS is NOT rolled back: it is a daily snapshot and the newer scores remain (the UI says so).
Then matching stream A re-evaluates the affected CVEs.

Not allowed: baselines (would empty the knowledge base), bundles that are not the newest import of
their producer, or when a previous revision's raw record was pruned by retention.
"""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from app import audit
from app.bundles.importer import LOCK_KB
from app.bundles.merge import _delete_children, _insert_children, _vuln_values, refresh_denormalised
from app.models import (Bundle, BundleImport, CoverageInterval, KevEntry, KevEntryHistory, SourceState, Vulnerability,
                        VulnerabilityRevision)
from app.vulns.nvd import normalize


class RollbackRefused(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def check(s: Session, bundle_id: str) -> dict:
    """Preconditions + what a rollback would do (for the confirmation dialog)."""
    b = s.get(Bundle, bundle_id)
    if b is None:
        raise RollbackRefused("bundle not found")
    if b.status != "imported":
        raise RollbackRefused(f"bundle is {b.status}; only imported bundles can be rolled back")
    if b.bundle_type == "baseline":
        raise RollbackRefused("a baseline cannot be rolled back (it would empty the knowledge base); import a newer "
                              "baseline instead")
    newer = s.scalar(select(Bundle.sequence).where(Bundle.producer_id == b.producer_id, Bundle.status == "imported",
                                                   Bundle.sequence > b.sequence).limit(1))
    if newer is not None:
        raise RollbackRefused(f"bundle #{newer} was imported after it; roll back newer bundles first")
    rows = s.execute(text("""
        SELECT v.cve_id, r.previous_revision_id, (p.raw IS NOT NULL) AS prev_raw
        FROM vulnerability_revision r JOIN vulnerability v ON v.id = r.vulnerability_id AND v.current_revision_id = r.id
        LEFT JOIN vulnerability_revision p ON p.id = r.previous_revision_id
        WHERE r.bundle_id = :b"""), {"b": b.id}).all()
    restore, remove, blocked = [], [], []
    for cve_id, previous, prev_raw in rows:
        if previous is None:
            remove.append(cve_id)
        else:
            (restore if prev_raw else blocked).append(cve_id)
    if blocked:
        raise RollbackRefused(f"previous raw records were pruned by retention for {len(blocked)} CVE(s) "
                              f"(e.g. {blocked[0]}); rollback impossible")
    imports = s.scalars(select(BundleImport.id).where(BundleImport.bundle_id == b.id,
                                                      BundleImport.status == "completed")).all()
    kev_changes = s.scalar(text("SELECT count(*) FROM kev_entry_history WHERE import_id = ANY(:i)"),
                           {"i": list(imports)}) if imports else 0
    return {"bundle_id": b.id, "sequence": b.sequence, "restore_previous_revision": len(restore),
            "remove_new_cves": len(remove), "remove_sample": remove[:10], "kev_changes": kev_changes,
            "epss": "not rolled back (newer daily scores remain)", "import_ids": list(imports)}


def rollback(s: Session, bundle_id: str, *, actor: str, reason: str) -> dict:
    s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": LOCK_KB})
    plan = check(s, bundle_id)
    b = s.get(Bundle, bundle_id)
    affected: list[int] = []
    for r in s.scalars(select(VulnerabilityRevision).where(VulnerabilityRevision.bundle_id == b.id)).all():
        v = s.get(Vulnerability, r.vulnerability_id)
        if v is None or v.current_revision_id != r.id:
            continue
        r.change_summary = {**(r.change_summary or {}), "rolled_back": True, "rolled_back_at": _now().isoformat(),
                            "rolled_back_by": actor}
        if r.previous_revision_id is None:
            s.delete(v)                                   # introduced by this bundle: did not exist before
            continue
        prev = s.get(VulnerabilityRevision, r.previous_revision_id)
        n = normalize(prev.raw)
        s.execute(update(Vulnerability).where(Vulnerability.id == v.id).values(
            **_vuln_values(n), current_revision_id=prev.id, revision_count=prev.revision)
            .execution_options(synchronize_session=False))
        _delete_children(s, [v.id])
        _insert_children(s, [(v.id, n)])
        affected.append(v.id)
    imports = plan["import_ids"]
    if imports:
        for h in s.scalars(select(KevEntryHistory).where(KevEntryHistory.import_id.in_(imports))
                           .order_by(KevEntryHistory.id.desc())).all():
            entry = s.get(KevEntry, h.cve_id)
            before = s.scalar(select(KevEntryHistory).where(KevEntryHistory.cve_id == h.cve_id,
                                                            KevEntryHistory.id < h.id)
                              .order_by(KevEntryHistory.id.desc()).limit(1))
            if entry is None:
                continue
            if before is None or before.change == "removed":
                entry.present, entry.removed_at = False, _now()
            elif before.raw:
                entry.raw, entry.present, entry.removed_at = before.raw, True, None
                entry.catalog_version = before.catalog_version
    s.execute(update(CoverageInterval).where(CoverageInterval.bundle_id == b.id).values(active=False))
    prev_bundle = s.scalar(select(Bundle).where(Bundle.producer_id == b.producer_id, Bundle.status == "imported",
                                                Bundle.sequence < b.sequence).order_by(Bundle.sequence.desc()).limit(1))
    if prev_bundle is not None:
        for name, info in prev_bundle.providers.items():
            if name == "epss":
                continue
            st = s.get(SourceState, name)
            if st is not None and st.last_bundle_id == b.id:
                st.to_state, st.dataset_version = info["to_state"], info["dataset_version"]
                st.last_bundle_id, st.source_created_at = prev_bundle.id, prev_bundle.source_created_at
    b.status, b.rolled_back_at, b.rolled_back_by = "rolled_back", _now(), actor
    s.execute(update(BundleImport).where(BundleImport.bundle_id == b.id, BundleImport.status == "completed")
              .values(status="rolled_back"))
    s.flush()
    refresh_denormalised(s)
    audit.record(s, actor=actor, action="bundle.rolled_back", entity_type="bundle", entity_id=b.id,
                 before={"status": "imported", "sequence": b.sequence}, after=plan, reason=reason)
    return {**plan, "affected_vulnerability_ids": affected}
