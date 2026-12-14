"""
Bundle import pipeline (docs/architecture.md section 5):

  received -> verified -> extracted -> staged -> merged -> matched -> risk_calculated -> completed

One job per archive. The job is restartable at any point:
- before `merged` nothing has touched the knowledge base; staging resumes from the first file
  without a checkpoint (or verification is redone if extraction is gone);
- `merged` is one transaction, so a crash leaves either nothing or everything;
- after `merged`, matching and risk are idempotent recalculations.
A rejected bundle is moved to the quarantine directory with a reason file.
"""
from __future__ import annotations

import json
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import delete, func, select, text
from sqlalchemy.orm import Session

from app import audit
from app.bundles import coverage, merge, staging
from app.bundles.errors import HINTS, BundleImportFailed, BundleRejected
from app.bundles.manifest import validate_manifest
from app.bundles.verify import VerifiedBundle, sha256_file, verify_archive
from app.config import settings
from app.db import session_scope
from app.jobs import queue
from app.jobs.registry import JobContext, handler
from app.models import (Bundle, BundleFile, BundleImport, BundleImportError, BundleImportStage, CoverageInterval,
                        StagedEpss, StagedRecord, VulnerabilityChange)

log = logging.getLogger("app.bundles.import")

STAGES = ["received", "verified", "extracted", "staged", "merged", "matched", "risk_calculated", "completed"]
LOCK_KB = 7_401_001          # advisory lock: knowledge base merge
STAGE_PROGRESS = {s: i / (len(STAGES) - 1) for i, s in enumerate(STAGES)}


def _now() -> datetime:
    return datetime.now(timezone.utc)


def work_dir(import_id: int) -> Path:
    return settings.path(settings.bundles.work_dir) / f"import-{import_id}"


# --------------------------------------------------------------------------------------------
# creating an import
# --------------------------------------------------------------------------------------------
def create_import(session: Session, source_file: Path, *, file_name: str, source: str, operator: str,
                  move: bool, notes: str | None = None) -> BundleImport:
    """Register an archive and queue its import job. The archive is moved/copied into the work area."""
    if not file_name.lower().endswith(".7z"):
        raise ValueError("bundle files must have the .7z extension")
    safe_name = Path(file_name).name
    imp = BundleImport(file_name=safe_name, source=source, operator=operator, status="queued", stage="received",
                       notes=notes)
    session.add(imp)
    session.flush()
    target_dir = work_dir(imp.id)
    if target_dir.exists():
        shutil.rmtree(target_dir)
    target_dir.mkdir(parents=True)
    target = target_dir / "archive.7z"
    if move:
        shutil.move(str(source_file), target)
    else:
        shutil.copyfile(source_file, target)
    imp.archive_path = str(target)
    imp.archive_size = target.stat().st_size
    for stage in STAGES:
        session.add(BundleImportStage(import_id=imp.id, stage=stage))
    job = queue.enqueue(session, "bundle_import", {"import_id": imp.id}, priority=10,
                        idempotency_key=f"bundle_import:{imp.id}", created_by=operator)
    imp.job_id = job.id
    audit.record(session, actor=operator, action="bundle.import_queued", entity_type="bundle_import",
                 entity_id=imp.id, after={"file_name": safe_name, "source": source, "size": imp.archive_size},
                 actor_type="user" if source == "upload" else "system")
    return imp


def retry_import(session: Session, import_id: int, operator: str) -> BundleImport:
    imp = session.get(BundleImport, import_id)
    if imp is None:
        raise LookupError("import not found")
    if imp.status not in ("failed",):
        raise ValueError(f"only failed imports can be retried (status is {imp.status}); rejected bundles must be "
                         "re-transferred")
    if not imp.archive_path or not Path(imp.archive_path).exists():
        raise ValueError("the archive of this import is no longer in the work area; import the file again")
    imp.status, imp.error_code, imp.error_message, imp.finished_at = "queued", None, None, None
    job = queue.enqueue(session, "bundle_import", {"import_id": imp.id}, priority=10,
                        idempotency_key=f"bundle_import:{imp.id}", created_by=operator)
    imp.job_id = job.id
    audit.record(session, actor=operator, action="bundle.import_retried", entity_type="bundle_import",
                 entity_id=imp.id)
    return imp


# --------------------------------------------------------------------------------------------
# bookkeeping helpers (separate short transactions, visible while the import runs)
# --------------------------------------------------------------------------------------------
def _stage(import_id: int, stage: str, status: str, records: int | None = None, **detail) -> None:
    with session_scope() as s:
        row = s.scalar(select(BundleImportStage).where(BundleImportStage.import_id == import_id,
                                                       BundleImportStage.stage == stage))
        if row is None:
            row = BundleImportStage(import_id=import_id, stage=stage)
            s.add(row)
        row.status = status
        if status == "running" and row.started_at is None:
            row.started_at = _now()
        if status in ("done", "failed", "skipped"):
            row.finished_at = _now()
        if records is not None:
            row.records = records
        if detail:
            row.detail = {**(row.detail or {}), **detail}
        imp = s.get(BundleImport, import_id)
        imp.stage = stage
        if status == "done":
            imp.progress = max(imp.progress, STAGE_PROGRESS[stage])


def _stage_done(session: Session, import_id: int, stage: str) -> bool:
    return session.scalar(select(BundleImportStage.status).where(
        BundleImportStage.import_id == import_id, BundleImportStage.stage == stage)) == "done"


def _error(import_id: int, stage: str, code: str, message: str, **detail) -> None:
    with session_scope() as s:
        s.add(BundleImportError(import_id=import_id, stage=stage, code=code, message=message[:4000],
                                file=detail.pop("file", None), line=detail.pop("line", None),
                                detail={**detail, "hint": HINTS.get(code)}))


def _move_out(imp: BundleImport, base: str, reason: dict | None = None) -> str | None:
    if not imp.archive_path or not Path(imp.archive_path).exists():
        return imp.archive_path
    dest_dir = settings.path(base) / _now().strftime("%Y-%m")
    dest_dir.mkdir(parents=True, exist_ok=True)
    dest = dest_dir / f"{imp.id:06d}-{imp.file_name}"
    shutil.move(imp.archive_path, dest)
    if reason is not None:
        dest.with_suffix(dest.suffix + ".reason.json").write_text(json.dumps(reason, indent=2, default=str))
    return str(dest)


def _cleanup_work(import_id: int) -> None:
    if not settings.bundles.keep_work_dirs:
        shutil.rmtree(work_dir(import_id), ignore_errors=True)


def _clear_staging(session: Session, import_id: int) -> None:
    session.execute(delete(StagedRecord).where(StagedRecord.import_id == import_id))
    session.execute(delete(StagedEpss).where(StagedEpss.import_id == import_id))


# --------------------------------------------------------------------------------------------
# the job
# --------------------------------------------------------------------------------------------
@handler("bundle_import")
def run_import(ctx: JobContext, payload: dict) -> dict:
    import_id = int(payload["import_id"])
    with session_scope() as s:
        imp = s.get(BundleImport, import_id)
        if imp is None:
            raise queue.PermanentJobError(f"bundle import {import_id} does not exist")
        if imp.status in ("completed", "duplicate", "rejected", "rolled_back"):
            return {"status": imp.status, "note": "nothing to do"}
        imp.status, imp.started_at = "running", imp.started_at or _now()
        # a retry starts clean: earlier attempts' errors stay in the import's error log, not on the row
        imp.error_code, imp.error_message, imp.finished_at = None, None, None
    try:
        result = _pipeline(ctx, import_id)
    except BundleRejected as exc:
        _reject(import_id, exc)
        raise queue.PermanentJobError(f"{exc.code}: {exc.message}") from exc
    except BundleImportFailed as exc:
        _fail(import_id, exc.code, exc.message, ctx)
        raise
    except Exception as exc:
        _fail(import_id, "INTERNAL_ERROR", f"{type(exc).__name__}: {exc}", ctx)
        raise
    return result


def _current_stage(import_id: int) -> str:
    with session_scope() as s:
        return s.scalar(select(BundleImport.stage).where(BundleImport.id == import_id)) or "received"


def _reject(import_id: int, exc: BundleRejected) -> None:
    stage = _current_stage(import_id)
    _error(import_id, stage, exc.code, exc.message, **exc.detail)
    _stage(import_id, stage, "failed")
    with session_scope() as s:
        imp = s.get(BundleImport, import_id)
        _clear_staging(s, import_id)
        imp.status, imp.error_code, imp.error_message, imp.finished_at = "rejected", exc.code, exc.message, _now()
        imp.archive_path = _move_out(imp, settings.bundles.quarantine_dir,
                                     {"code": exc.code, "message": exc.message, "detail": exc.detail,
                                      "hint": HINTS.get(exc.code), "at": _now()})
        audit.record(s, actor="system", actor_type="system", action="bundle.rejected", entity_type="bundle_import",
                     entity_id=import_id, after={"code": exc.code, "message": exc.message})
    _cleanup_work(import_id)
    log.warning("bundle rejected", extra={"import_id": import_id, "code": exc.code, "reason": exc.message})
    _alert("bundle_import_failed", import_id, f"Bundle rejected: {exc.code}", exc.message)


def _fail(import_id: int, code: str, message: str, ctx: JobContext) -> None:
    stage = _current_stage(import_id)
    _error(import_id, stage, code, message, attempt=ctx.attempt)
    with session_scope() as s:
        imp = s.get(BundleImport, import_id)
        imp.status, imp.error_code, imp.error_message = "failed", code, message[:4000]
        imp.finished_at = _now()
    log.error("bundle import failed", extra={"import_id": import_id, "code": code, "reason": message[:500]})
    _alert("bundle_import_failed", import_id, f"Bundle import failed: {code}", message)


def _alert(kind: str, import_id: int, title: str, body: str) -> None:
    try:
        from app.alerts.engine import raise_system_alert
        with session_scope() as s:
            raise_system_alert(s, kind, title=title, body=body, entity_type="bundle_import", entity_id=str(import_id),
                               dedup=f"{kind}:{import_id}")
    except Exception:                                   # alerting must never break the import bookkeeping
        log.exception("could not raise alert")


def _pipeline(ctx: JobContext, import_id: int) -> dict:
    with session_scope() as s:
        imp = s.get(BundleImport, import_id)
        archive = Path(imp.archive_path) if imp.archive_path else None
        file_name = imp.file_name
        all_staged = bool(imp.manifest) and _stage_done(s, import_id, "staged")
        merged = _stage_done(s, import_id, "merged")

    vb: VerifiedBundle | None = None
    if not merged and not all_staged:
        if archive is None or not archive.exists():
            raise BundleImportFailed("ARCHIVE_MISSING", "the archive is no longer in the work area")
        vb = _verify(ctx, import_id, archive, file_name)
        if vb is None:                                   # duplicate
            return {"status": "duplicate"}
        _stage_files(ctx, import_id, vb)

    if not merged:
        _merge(ctx, import_id)

    with session_scope() as s:
        matched = _stage_done(s, import_id, "matched")
    if not matched:
        _stage(import_id, "matched", "running")
        from app.matching.engine import Cause, rematch, rematch_for_import
        result = rematch_for_import(import_id, actor=f"bundle-import:{import_id}")
        # New intelligence brings new CPE products: identities that were unmapped or uncertain
        # before may now resolve (or get better suggestions). Analyst decisions are never touched.
        with session_scope() as s:
            from app.models import SoftwareObservation
            from app.software.identity import resolve_observations
            undecided = s.scalars(select(SoftwareObservation).where(
                SoftwareObservation.present,
                SoftwareObservation.resolution_status.in_(("pending", "unmapped", "needs_review")))).all()
            touched = resolve_observations(s, list(undecided))
        result["identities_re_resolved"] = len(undecided)
        if touched:
            result["identity_rematch"] = rematch(sv_ids=touched, cause=Cause("bundle", str(import_id))).as_dict()
        _stage(import_id, "matched", "done", records=result.get("pairs_evaluated"), **result)

    with session_scope() as s:
        risk_done = _stage_done(s, import_id, "risk_calculated")
    if not risk_done:
        _stage(import_id, "risk_calculated", "running")
        from app.risk.engine import recalculate_for_import
        result = recalculate_for_import(import_id)
        _stage(import_id, "risk_calculated", "done", records=result.get("scored"), **result)

    with session_scope() as s:
        imp = s.get(BundleImport, import_id)
        imp.archive_path = _move_out(imp, settings.bundles.archive_dir)
        imp.status, imp.stage, imp.progress, imp.finished_at = "completed", "completed", 1.0, _now()
        stats = imp.stats
    _stage(import_id, "completed", "done")
    _cleanup_work(import_id)
    try:
        from app.alerts.engine import evaluate_after_import
        evaluate_after_import(import_id)
    except Exception:
        log.exception("alert evaluation after import failed", extra={"import_id": import_id})
    log.info("bundle import completed", extra={"import_id": import_id, "stats": stats})
    return {"status": "completed", "stats": stats}


def _verify(ctx: JobContext, import_id: int, archive: Path, file_name: str) -> VerifiedBundle | None:
    wd = work_dir(import_id)
    for sub in ("meta", "x"):
        shutil.rmtree(wd / sub, ignore_errors=True)
    _stage(import_id, "received", "running")

    def progress(stage: str, detail: dict) -> None:
        if stage == "received":
            _stage(import_id, "received", "done", **detail)
            with session_scope() as s:
                imp = s.get(BundleImport, import_id)
                imp.archive_sha256, imp.archive_size = detail["archive_sha256"], detail["archive_size"]
            _stage(import_id, "verified", "running")
        elif stage == "verified":
            _stage(import_id, "verified", "done", **detail)
            _stage(import_id, "extracted", "running")
        elif stage == "extracted":
            _stage(import_id, "extracted", "done", records=detail.get("files_verified"), **detail)

    # Same archive bytes already imported: report a duplicate without unpacking anything.
    digest = sha256_file(archive)
    with session_scope() as s:
        earlier = s.scalar(select(BundleImport).where(BundleImport.archive_sha256 == digest,
                                                      BundleImport.status == "completed",
                                                      BundleImport.id != import_id))
        if earlier is not None:
            _mark_duplicate(s, import_id, earlier.bundle_id, f"identical archive already imported (import "
                                                             f"#{earlier.id})", digest)
            return None

    vb = verify_archive(archive, wd, file_name, progress=progress)
    m = vb.manifest
    with session_scope() as s:
        imp = s.get(BundleImport, import_id)
        imp.manifest = m
        imp.signature = {"key_id": vb.signature.key_id, "key_status": vb.signature.key_status,
                         "fingerprint": vb.signature.fingerprint, "algorithm": "Ed25519", "status": "valid",
                         "verified_at": _now().isoformat()}
        imp.segment_index = m["segment"]["index"]
        imp.warnings = vb.warnings
        bundle = s.get(Bundle, m["bundle_id"])
        if bundle is not None and imp.segment_index in (bundle.segments_merged or []):
            _mark_duplicate(s, import_id, bundle.id, f"bundle {bundle.id} segment {imp.segment_index} was already "
                                                     "imported", digest)
            return None
        conflict = s.scalar(select(Bundle).where(Bundle.producer_id == m["producer"]["id"],
                                                 Bundle.sequence == m["sequence"], Bundle.id != m["bundle_id"]))
        if conflict is not None:
            raise BundleRejected("SEQUENCE_CONFLICT", f"producer {m['producer']['id']} already used sequence "
                                 f"{m['sequence']} for bundle {conflict.id}", existing_bundle=conflict.id)
        if bundle is None:
            bundle = Bundle(id=m["bundle_id"], producer_id=m["producer"]["id"], producer_version=m["producer"]["version"],
                            sequence=m["sequence"], previous_sequence=m["previous_sequence"],
                            bundle_type=m["bundle_type"], is_recovery=m["recovery"]["is_recovery"],
                            recovery_reason=m["recovery"]["reason"], covers_sequences=m["recovery"]["covers_sequences"],
                            baseline_id=m["baseline"]["baseline_id"], contract_version=m["contract_version"],
                            source_created_at=vb.manifest_check.created_at, segment_count=m["segment"]["count"],
                            segments_merged=[], signing_key_id=vb.signature.key_id, providers=m["providers"],
                            status="importing")
            s.add(bundle)
        imp.bundle_id = bundle.id
        imp.gap_report = _gap_preview(s, m)
        s.flush()
        existing = {bf.path: bf for bf in s.scalars(select(BundleFile).where(BundleFile.import_id == import_id))}
        for f in m["files"]:
            if f["provider"] in vb.manifest_check.skipped_providers or f["path"] in existing:
                continue
            s.add(BundleFile(import_id=import_id, path=f["path"], provider=f["provider"], sha256=f["sha256"],
                             size=f["size"], records=f["records"]))
    return vb


def _mark_duplicate(s: Session, import_id: int, bundle_id: str | None, message: str, digest: str) -> None:
    imp = s.get(BundleImport, import_id)
    imp.archive_sha256 = digest
    imp.bundle_id = bundle_id
    imp.status, imp.stage, imp.progress, imp.finished_at = "duplicate", "completed", 1.0, _now()
    imp.warnings = [*(imp.warnings or []), message]
    imp.archive_path = _move_out(imp, settings.bundles.archive_dir)
    for row in s.scalars(select(BundleImportStage).where(BundleImportStage.import_id == import_id)):
        if row.status in ("pending", "running"):
            row.status = "skipped"
    audit.record(s, actor="system", actor_type="system", action="bundle.duplicate", entity_type="bundle_import",
                 entity_id=import_id, after={"message": message})
    log.info("duplicate bundle", extra={"import_id": import_id, "detail": message})


def _gap_preview(s: Session, m: dict) -> dict:
    """What this bundle will do to completeness, recorded on the import for operators."""
    imported = set(s.scalars(select(Bundle.sequence).where(Bundle.producer_id == m["producer"]["id"],
                                                          Bundle.status == "imported")).all())
    report: dict = {"previous_sequence": m["previous_sequence"], "missing_before": []}
    if m["bundle_type"] == "delta" and imported:
        last = max(imported)
        report["missing_before"] = [n for n in range(last + 1, m["sequence"]) if n not in imported][:200]
        report["last_imported_sequence"] = last
    nvd = m["providers"].get("nvd")
    if nvd and nvd["from_state"]:
        high = s.scalar(select(func.max(CoverageInterval.to_ts)).where(CoverageInterval.provider == "nvd",
                                                                       CoverageInterval.active))
        start = datetime.fromisoformat(nvd["from_state"]["last_modified"].replace("Z", "+00:00"))
        report["nvd_from"] = nvd["from_state"]["last_modified"]
        report["nvd_covered_until"] = high.isoformat() if high else None
        report["opens_coverage_gap"] = high is None or start > high
    return report


def _stage_files(ctx: JobContext, import_id: int, vb: VerifiedBundle) -> None:
    _stage(import_id, "staged", "running")
    with session_scope() as s:
        files = s.scalars(select(BundleFile).where(BundleFile.import_id == import_id).order_by(BundleFile.id)).all()
    providers = vb.manifest_check.providers
    total = 0
    for i, bf in enumerate(files, 1):
        if bf.status == "staged":
            total += bf.staged_records
            continue
        path = vb.data_path(bf.path)
        with session_scope() as s:                       # one checkpoint per file
            staging.clear_file(s, bf)
            if bf.provider == "nvd":
                count = staging.stage_nvd(s, bf, path)
            elif bf.provider == "kev":
                count = staging.stage_kev(s, bf, path, providers["kev"]["to_state"])
            elif bf.provider == "epss":
                count = staging.stage_epss(s, bf, path, providers["epss"]["to_state"])
            else:
                continue
            staging.mark_staged(s, bf, count)
        total += count
        ctx.progress(stage="staged", files_done=i, files_total=len(files), records=total)
        log.info("staged file", extra={"import_id": import_id, "file": bf.path, "records": count})
    _stage(import_id, "staged", "done", records=total)


def _merge(ctx: JobContext, import_id: int) -> None:
    _stage(import_id, "merged", "running")
    stats: dict = {}
    with session_scope() as s:
        s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": LOCK_KB})
        imp = s.get(BundleImport, import_id)
        manifest = imp.manifest
        check = validate_manifest(json.dumps(manifest).encode())     # re-derive providers (already verified)
        bundle = s.get(Bundle, imp.bundle_id)
        s.execute(delete(VulnerabilityChange).where(VulnerabilityChange.import_id == import_id))
        if "nvd" in check.providers:
            stats["nvd"] = merge.merge_nvd(s, import_id, bundle.id)
        if "kev" in check.providers:
            stats["kev"] = merge.merge_kev(s, import_id, check.providers["kev"]["to_state"])
        if "epss" in check.providers:
            stats["epss"] = merge.merge_epss(s, import_id, check.providers["epss"]["to_state"])
        merge.refresh_denormalised(s)
        segments = sorted(set(bundle.segments_merged or []) | {imp.segment_index or 1})
        bundle.segments_merged = segments
        if len(segments) >= bundle.segment_count:
            bundle.status, bundle.imported_at = "imported", _now()
            merge.advance_source_state(s, manifest, import_id)
            nvd = check.providers.get("nvd")
            if nvd:
                from_ts = (datetime.fromisoformat(nvd["from_state"]["last_modified"].replace("Z", "+00:00"))
                           if nvd["from_state"] else None)
                to_ts = datetime.fromisoformat(nvd["to_state"]["last_modified"].replace("Z", "+00:00"))
                s.add(CoverageInterval(provider="nvd", producer_id=manifest["producer"]["id"], from_ts=from_ts,
                                       to_ts=to_ts, bundle_id=bundle.id, sequence=bundle.sequence,
                                       import_id=import_id))
        else:
            bundle.status = "partial"
        _clear_staging(s, import_id)
        s.flush()
        stats["completeness"] = coverage.intelligence_completeness(s)
        imp.stats = stats
        audit.record(s, actor="system", actor_type="system", action="bundle.merged", entity_type="bundle",
                     entity_id=bundle.id, after={"sequence": bundle.sequence, "type": bundle.bundle_type,
                                                 "nvd": stats.get("nvd"), "kev": stats.get("kev"),
                                                 "epss": {k: v for k, v in (stats.get("epss") or {}).items()}})
    _stage(import_id, "merged", "done", records=(stats.get("nvd") or {}).get("total"),
           nvd=stats.get("nvd"), kev=stats.get("kev"), epss=stats.get("epss"))
    log.info("bundle merged", extra={"import_id": import_id, "stats": {k: v for k, v in stats.items()
                                                                      if k != "completeness"}})
