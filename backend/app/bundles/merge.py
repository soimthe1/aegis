"""
Merge staged records into the knowledge base. The caller runs everything here in ONE database
transaction: either the whole bundle segment is applied, or nothing is.

Rules:
- NVD: a record is applied only if its lastModified is not older than the stored one (out-of-order and
  recovery bundles cannot regress data); identical content is a no-op (idempotent re-import); every
  applied change becomes a new vulnerability_revision with the raw record and a change summary.
- KEV / EPSS are snapshots: applied only if not older than the snapshot already imported.
- Every change is listed in vulnerability_change, the input of incremental matching (stream A).
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timezone

from sqlalchemy import bindparam, delete, insert, select, text, update
from sqlalchemy.orm import Session

from app.models import (AffectedConfiguration, CnaAffected, CpeMatch, CvssMetric, KevEntry, KevEntryHistory,
                        SourceState, StagedRecord, Vulnerability, VulnerabilityChange, VulnerabilityReference,
                        VulnerabilityRevision)
from app.vulns.nvd import NormalizedCve, normalize, summarize_change

log = logging.getLogger("app.bundles.merge")
BATCH = 500


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _vuln_values(n: NormalizedCve) -> dict:
    p = n.primary
    return dict(cve_id=n.cve_id, source_identifier=n.source_identifier, vuln_status=n.vuln_status,
                is_rejected=n.is_rejected, title=n.title, description=n.description, published=n.published,
                last_modified=n.last_modified, cvss_version=p.version if p else None,
                cvss_score=p.base_score if p else None, cvss_vector=p.vector if p else None,
                cvss_source=p.source if p else None, severity=n.severity, cwe_ids=n.cwe_ids,
                applicability_status=n.applicability_status, content_hash=n.content_hash, updated_at=_now())


def _insert_children(session: Session, items: list[tuple[int, NormalizedCve]]) -> None:
    cvss, refs, cna, configs, config_matches = [], [], [], [], []
    for vid, n in items:
        cvss += [dict(vulnerability_id=vid, version=m.version, source=m.source, type=m.type,
                      base_score=m.base_score, base_severity=m.base_severity, vector=m.vector,
                      exploitability_score=m.exploitability_score, impact_score=m.impact_score) for m in n.cvss]
        refs += [dict(vulnerability_id=vid, url=r["url"], source=r["source"], tags=r["tags"]) for r in n.references]
        cna += [dict(vulnerability_id=vid, source=a.source, vendor=a.vendor, product=a.product,
                     vendor_norm=a.vendor_norm[:256], product_norm=a.product_norm[:256], versions=a.versions)
                for a in n.affected]
        for c in n.configurations:
            configs.append(dict(vulnerability_id=vid, config_index=c.index, operator=c.operator, shape=c.shape,
                                unsupported_reason=c.reason, platforms=c.platforms, raw=c.raw))
            config_matches.append((vid, c.matches))
    if cvss:
        session.execute(insert(CvssMetric), cvss)
    if refs:
        session.execute(insert(VulnerabilityReference), refs)
    if cna:
        session.execute(insert(CnaAffected), cna)
    if configs:
        ids = session.execute(insert(AffectedConfiguration).returning(AffectedConfiguration.id,
                                                                      sort_by_parameter_order=True), configs).scalars().all()
        matches = []
        for config_id, (vid, ms) in zip(ids, config_matches):
            matches += [dict(vulnerability_id=vid, configuration_id=config_id, node_index=m.node_index,
                             criteria=m.criteria, match_criteria_id=m.match_criteria_id, part=m.part,
                             vendor=m.vendor[:256], product=m.product[:256], version=m.version[:128],
                             update=m.update[:128], target_sw=m.target_sw[:128],
                             version_start_including=m.version_start_including,
                             version_start_excluding=m.version_start_excluding,
                             version_end_including=m.version_end_including,
                             version_end_excluding=m.version_end_excluding) for m in ms]
        for start in range(0, len(matches), 5000):
            session.execute(insert(CpeMatch), matches[start:start + 5000])


def _delete_children(session: Session, vids: list[int]) -> None:
    if not vids:
        return
    for model in (CvssMetric, VulnerabilityReference, CnaAffected, AffectedConfiguration):   # cpe_match cascades
        session.execute(delete(model).where(model.vulnerability_id.in_(vids)))


def merge_nvd(session: Session, import_id: int, bundle_id: str) -> dict:
    stats = {"total": 0, "new": 0, "modified": 0, "unchanged": 0, "stale": 0, "rejected": 0}
    last_id = 0
    while True:
        batch = session.execute(select(StagedRecord.id, StagedRecord.raw)
                                .where(StagedRecord.import_id == import_id, StagedRecord.provider == "nvd",
                                       StagedRecord.id > last_id)
                                .order_by(StagedRecord.id).limit(BATCH)).all()
        if not batch:
            break
        last_id = batch[-1].id
        records = [(raw, normalize(raw)) for _, raw in batch]
        cves = [n.cve_id for _, n in records]
        existing = {r.cve_id: r for r in session.execute(
            select(Vulnerability.id, Vulnerability.cve_id, Vulnerability.last_modified, Vulnerability.content_hash,
                   Vulnerability.current_revision_id, Vulnerability.revision_count, Vulnerability.is_rejected)
            .where(Vulnerability.cve_id.in_(cves))).all()}
        old_raw = {}
        rev_ids = [e.current_revision_id for e in existing.values() if e.current_revision_id]
        if rev_ids:
            old_raw = dict(session.execute(select(VulnerabilityRevision.id, VulnerabilityRevision.raw)
                                           .where(VulnerabilityRevision.id.in_(rev_ids))).all())
        new_rows, new_norms, changed = [], [], []
        for raw, n in records:
            stats["total"] += 1
            e = existing.get(n.cve_id)
            if e is not None:
                if n.last_modified < e.last_modified:
                    stats["stale"] += 1
                    continue
                if n.content_hash == e.content_hash:
                    stats["unchanged"] += 1
                    continue
                changed.append((e, raw, n))
            else:
                new_rows.append(_vuln_values(n) | {"revision_count": 0})
                new_norms.append((raw, n))

        # new vulnerabilities
        if new_rows:
            ids = session.execute(insert(Vulnerability).returning(Vulnerability.id, sort_by_parameter_order=True),
                                  new_rows).scalars().all()
            revs = [dict(vulnerability_id=vid, revision=1, source_last_modified=n.last_modified,
                         content_hash=n.content_hash, raw=raw, bundle_id=bundle_id, import_id=import_id,
                         change_summary=summarize_change(None, n), previous_revision_id=None)
                    for vid, (raw, n) in zip(ids, new_norms)]
            rev_ids_new = session.execute(insert(VulnerabilityRevision).returning(
                VulnerabilityRevision.id, sort_by_parameter_order=True), revs).scalars().all()
            vt = Vulnerability.__table__                  # Core statement: executemany UPDATE by id
            session.execute(update(vt).where(vt.c.id == bindparam("vid"))
                            .values(current_revision_id=bindparam("rid"), revision_count=1),
                            [{"vid": vid, "rid": rid} for vid, rid in zip(ids, rev_ids_new)])
            _insert_children(session, [(vid, n) for vid, (_, n) in zip(ids, new_norms)])
            session.execute(insert(VulnerabilityChange), [
                dict(import_id=import_id, vulnerability_id=vid, kind="rejected" if n.is_rejected else "new",
                     detail={"cve_id": n.cve_id}) for vid, (_, n) in zip(ids, new_norms)])
            stats["new"] += len(ids)
            stats["rejected"] += sum(1 for _, n in new_norms if n.is_rejected)

        # modified vulnerabilities
        if changed:
            revs, summaries = [], []
            for e, raw, n in changed:
                previous = old_raw.get(e.current_revision_id)
                summary = summarize_change(normalize(previous) if previous else None, n)
                if summary.get("kind") == "published":
                    summary["kind"] = "modified"
                summaries.append(summary)
                revs.append(dict(vulnerability_id=e.id, revision=e.revision_count + 1,
                                 source_last_modified=n.last_modified, content_hash=n.content_hash, raw=raw,
                                 bundle_id=bundle_id, import_id=import_id, change_summary=summary,
                                 previous_revision_id=e.current_revision_id))
            rev_ids_new = session.execute(insert(VulnerabilityRevision).returning(
                VulnerabilityRevision.id, sort_by_parameter_order=True), revs).scalars().all()
            for (e, _, n), rid in zip(changed, rev_ids_new):
                session.execute(update(Vulnerability).where(Vulnerability.id == e.id).values(
                    **_vuln_values(n), current_revision_id=rid, revision_count=e.revision_count + 1)
                    .execution_options(synchronize_session=False))
            _delete_children(session, [e.id for e, _, _ in changed])
            _insert_children(session, [(e.id, n) for e, _, n in changed])
            session.execute(insert(VulnerabilityChange), [
                dict(import_id=import_id, vulnerability_id=e.id,
                     kind="rejected" if (n.is_rejected and not e.is_rejected) else "modified", detail=summary)
                for (e, _, n), summary in zip(changed, summaries)])
            stats["modified"] += len(changed)
            stats["rejected"] += sum(1 for e, _, n in changed if n.is_rejected and not e.is_rejected)
    return stats


def _parse_date(value) -> date | None:
    if not value:
        return None
    try:
        return date.fromisoformat(str(value)[:10])
    except ValueError:
        return None


def _snapshot_is_newer(session: Session, provider: str, key: str, incoming: str) -> bool:
    state = session.get(SourceState, provider)
    current = (state.to_state or {}).get(key) if state else None
    return current is None or str(incoming) >= str(current)


def merge_kev(session: Session, import_id: int, to_state: dict) -> dict:
    stats = {"total": 0, "added": 0, "updated": 0, "removed": 0, "skipped_older_snapshot": False}
    if not _snapshot_is_newer(session, "kev", "date_released", to_state["date_released"]):
        stats["skipped_older_snapshot"] = True
        return stats
    version = to_state["catalog_version"]
    current = {k.cve_id: k for k in session.scalars(select(KevEntry))}
    incoming = session.execute(select(StagedRecord.record_key, StagedRecord.raw).where(
        StagedRecord.import_id == import_id, StagedRecord.provider == "kev")).all()
    seen, history, added_cves, removed_cves = set(), [], [], []
    for cve, raw in incoming:
        stats["total"] += 1
        seen.add(cve)
        values = dict(vendor_project=raw.get("vendorProject"), product=raw.get("product"),
                      vulnerability_name=raw.get("vulnerabilityName"), date_added=_parse_date(raw.get("dateAdded")),
                      short_description=raw.get("shortDescription"), required_action=raw.get("requiredAction"),
                      due_date=_parse_date(raw.get("dueDate")),
                      known_ransomware_use=raw.get("knownRansomwareCampaignUse"), notes=raw.get("notes"),
                      cwes=[str(c) for c in raw.get("cwes") or []], catalog_version=version, raw=raw)
        entry = current.get(cve)
        if entry is None:
            session.add(KevEntry(cve_id=cve, present=True, **values))
            history.append(dict(cve_id=cve, change="added", catalog_version=version, import_id=import_id, raw=raw))
            added_cves.append(cve)
            stats["added"] += 1
        elif not entry.present or entry.raw != raw:
            change = "added" if not entry.present else "updated"
            for k, v in values.items():
                setattr(entry, k, v)
            entry.present, entry.removed_at, entry.updated_at = True, None, _now()
            history.append(dict(cve_id=cve, change=change, catalog_version=version, import_id=import_id, raw=raw))
            if change == "added":
                added_cves.append(cve)
                stats["added"] += 1
            else:
                stats["updated"] += 1
        else:
            entry.catalog_version = version
    for cve, entry in current.items():
        if entry.present and cve not in seen:
            entry.present, entry.removed_at, entry.updated_at = False, _now(), _now()
            history.append(dict(cve_id=cve, change="removed", catalog_version=version, import_id=import_id, raw=None))
            removed_cves.append(cve)
            stats["removed"] += 1
    session.flush()
    if history:
        session.execute(insert(KevEntryHistory), history)
    for kind, cves in (("kev_added", added_cves), ("kev_removed", removed_cves)):
        if cves:
            session.execute(text("""
                INSERT INTO vulnerability_change (import_id, vulnerability_id, kind, detail)
                SELECT :imp, id, :kind, jsonb_build_object('cve_id', cve_id) FROM vulnerability WHERE cve_id = ANY(:cves)
            """), {"imp": import_id, "kind": kind, "cves": cves})
    return stats


def merge_epss(session: Session, import_id: int, to_state: dict) -> dict:
    stats = {"total": 0, "changed_for_exposed": 0, "skipped_older_snapshot": False}
    if not _snapshot_is_newer(session, "epss", "score_date", to_state["score_date"]):
        stats["skipped_older_snapshot"] = True
        return stats
    params = {"imp": import_id, "d": date.fromisoformat(to_state["score_date"]), "m": to_state.get("model_version")}
    stats["total"] = session.execute(text("SELECT count(*) FROM stg_epss WHERE import_id = :imp"), params).scalar()
    # Significant movement for CVEs we are exposed to drives risk recalculation and EPSS alerts.
    stats["changed_for_exposed"] = session.execute(text("""
        INSERT INTO vulnerability_change (import_id, vulnerability_id, kind, detail)
        SELECT :imp, v.id, 'epss', jsonb_build_object('cve_id', v.cve_id, 'before', v.epss, 'after', s.epss)
        FROM stg_epss s JOIN vulnerability v ON v.cve_id = s.cve_id
        WHERE s.import_id = :imp AND abs(COALESCE(v.epss, 0) - s.epss) >= 0.01
          AND EXISTS (SELECT 1 FROM exposure x WHERE x.vulnerability_id = v.id AND x.status = 'open')
    """), params).rowcount
    session.execute(text("""
        INSERT INTO epss_history (cve_id, score_date, epss, percentile)
        SELECT s.cve_id, :d, s.epss, s.percentile
        FROM stg_epss s JOIN vulnerability v ON v.cve_id = s.cve_id
        WHERE s.import_id = :imp AND EXISTS (SELECT 1 FROM exposure x WHERE x.vulnerability_id = v.id)
        ON CONFLICT (cve_id, score_date) DO UPDATE SET epss = excluded.epss, percentile = excluded.percentile
    """), params)
    session.execute(text("""
        INSERT INTO epss_score (cve_id, epss, percentile, score_date, model_version)
        SELECT cve_id, epss, percentile, :d, :m FROM stg_epss WHERE import_id = :imp
        ON CONFLICT (cve_id) DO UPDATE SET epss = excluded.epss, percentile = excluded.percentile,
            score_date = excluded.score_date, model_version = excluded.model_version
    """), params)
    return stats


def refresh_denormalised(session: Session) -> None:
    """KEV/EPSS flags on vulnerability rows and the CPE product index."""
    session.execute(text("""
        UPDATE vulnerability v SET kev = true, kev_date_added = k.date_added,
               title = COALESCE(v.title, k.vulnerability_name)
        FROM kev_entry k WHERE k.cve_id = v.cve_id AND k.present
          AND (NOT v.kev OR v.kev_date_added IS DISTINCT FROM k.date_added OR v.title IS NULL)"""))
    session.execute(text("""
        UPDATE vulnerability v SET kev = false, kev_date_added = NULL
        WHERE v.kev AND NOT EXISTS (SELECT 1 FROM kev_entry k WHERE k.cve_id = v.cve_id AND k.present)"""))
    session.execute(text("""
        UPDATE vulnerability v SET epss = e.epss, epss_percentile = e.percentile, epss_date = e.score_date
        FROM epss_score e WHERE e.cve_id = v.cve_id
          AND (v.epss IS DISTINCT FROM e.epss OR v.epss_date IS DISTINCT FROM e.score_date
               OR v.epss_percentile IS DISTINCT FROM e.percentile)"""))
    session.execute(text("DELETE FROM cpe_product"))
    session.execute(text("""
        INSERT INTO cpe_product (part, vendor, product, cve_count)
        SELECT part, vendor, product, count(DISTINCT vulnerability_id) FROM cpe_match GROUP BY part, vendor, product"""))


def _ts(value: str) -> datetime:
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def advance_source_state(session: Session, manifest: dict, import_id: int) -> None:
    producer = manifest["producer"]["id"]
    created = datetime.fromisoformat(manifest["created_at"].replace("Z", "+00:00"))
    for name, info in manifest["providers"].items():
        state = session.get(SourceState, name)
        if state is None:
            state = SourceState(provider=name, coverage=info["coverage"])
            session.add(state)
        if info["coverage"] == "snapshot":
            key = "date_released" if name == "kev" else "score_date"
            current = (state.to_state or {}).get(key)
            if current is not None and str(info["to_state"].get(key)) < str(current):
                continue                                  # older snapshot: do not move the state back
        else:
            current = (state.to_state or {}).get("last_modified")
            if current is not None and _ts(info["to_state"]["last_modified"]) < _ts(current):
                continue
        state.coverage, state.producer_id = info["coverage"], producer
        state.dataset_version, state.to_state = info["dataset_version"], info["to_state"]
        state.last_bundle_id, state.last_import_id = manifest["bundle_id"], import_id
        state.source_created_at, state.updated_at = created, _now()
