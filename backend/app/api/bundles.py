"""Bundle Imports & Sync: intake, verification results, processing pipeline, history, recovery and rollback."""
from __future__ import annotations

import tempfile
from pathlib import Path

from fastapi import APIRouter, Depends, File, HTTPException, UploadFile
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.api.common import Page, paginate
from app.auth.core import Principal, require
from app.bundles import coverage, importer
from app.bundles import rollback as rb
from app.bundles.errors import HINTS
from app.bundles.trust import load_trust_store
from app.config import settings
from app.db import get_session
from app.jobs import queue
from app.matching.engine import Cause, rematch
from app.models import (AuditEvent, Bundle, BundleFile, BundleImport, BundleImportError, BundleImportStage, Job,
                        SourceState)

router = APIRouter(prefix="/api/bundles", tags=["bundles"])


def _records(imp: BundleImport) -> dict:
    m = imp.manifest or {}
    return {k: (v.get("record_counts") or {}).get("total") for k, v in (m.get("providers") or {}).items()}


def _row(r) -> dict:
    imp, b = r
    duration = (imp.finished_at - imp.started_at).total_seconds() if imp.finished_at and imp.started_at else None
    recs = _records(imp)
    return {"id": imp.id, "file_name": imp.file_name, "status": imp.status, "stage": imp.stage,
            "progress": imp.progress, "bundle_id": imp.bundle_id, "bundle_type": b.bundle_type if b else None,
            "is_recovery": b.is_recovery if b else None, "sequence": b.sequence if b else None,
            "source_created_at": b.source_created_at if b else None, "size": imp.archive_size,
            "records": recs, "records_total": sum(v or 0 for v in recs.values()) if recs else None,
            "signature": (imp.signature or {}).get("status") or ("invalid" if imp.error_code and imp.error_code.startswith(
                ("SIGNATURE", "KEY")) else None),
            "duration_seconds": duration, "operator": imp.operator, "source": imp.source,
            "sha256": imp.archive_sha256, "error_code": imp.error_code, "queued_at": imp.queued_at,
            "finished_at": imp.finished_at, "bundle_status": b.status if b else None}


@router.get("/imports")
def imports(page: Page = Depends(), status: str | None = None, _: Principal = Depends(require("bundles.view")),
            s: Session = Depends(get_session)):
    q = select(BundleImport, Bundle).join(Bundle, Bundle.id == BundleImport.bundle_id, isouter=True)
    if status:
        q = q.where(BundleImport.status == status)
    return paginate(s, q.order_by(BundleImport.id.desc()), page, _row)


@router.get("/summary")
def summary(_: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    from app.freshness import freshness
    latest = s.execute(select(BundleImport, Bundle).join(Bundle, Bundle.id == BundleImport.bundle_id, isouter=True)
                       .order_by(BundleImport.id.desc()).limit(1)).first()
    pending = s.scalar(text("SELECT count(*) FROM bundle_import WHERE status IN ('queued','running')"))
    failed = s.scalar(text("""SELECT count(*) FROM bundle_import WHERE status IN ('failed','rejected')
                              AND queued_at >= now() - interval '30 days'"""))
    failed_prev = s.scalar(text("""SELECT count(*) FROM bundle_import WHERE status IN ('failed','rejected')
                                   AND queued_at >= now() - interval '60 days' AND queued_at < now() - interval '30 days'"""))
    rows = s.execute(text("""SELECT manifest FROM bundle_import WHERE status = 'completed'
                             AND finished_at >= now() - interval '30 days'""")).scalars().all()
    records = sum(sum((p.get("record_counts") or {}).get("total", 0) for p in (m or {}).get("providers", {}).values())
                  for m in rows)
    deltas = s.scalar(text("SELECT count(*) FROM bundle WHERE status = 'imported' AND bundle_type = 'delta'"))
    f = freshness(s)
    return {"latest": _row(latest) if latest else None, "pending": pending, "failed_30d": failed,
            "failed_prev_30d": failed_prev, "records_imported_30d": records, "intelligence": f["intelligence"],
            "rollback_points": min(deltas, 1), "imported_deltas": deltas,
            "intake_dir": str(settings.path(settings.bundles.intake_dir)),
            "watching_intake": True, "intake_scan_seconds": settings.bundles.intake_scan_seconds}


@router.get("/pipeline")
def pipeline(_: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    """Stages of the running import, or of the latest one."""
    imp = s.scalar(select(BundleImport).where(BundleImport.status.in_(("running", "queued")))
                   .order_by(BundleImport.id).limit(1)) or s.scalar(select(BundleImport).order_by(BundleImport.id.desc()).limit(1))
    if imp is None:
        return {"import": None, "stages": []}
    stages = s.scalars(select(BundleImportStage).where(BundleImportStage.import_id == imp.id)
                       .order_by(BundleImportStage.id)).all()
    return {"import": {"id": imp.id, "file_name": imp.file_name, "status": imp.status, "progress": imp.progress},
            "stages": [{"stage": st.stage, "status": st.status, "started_at": st.started_at,
                        "finished_at": st.finished_at, "records": st.records} for st in stages]}


@router.get("/imports/{import_id}")
def import_detail(import_id: int, _: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    r = s.execute(select(BundleImport, Bundle).join(Bundle, Bundle.id == BundleImport.bundle_id, isouter=True)
                  .where(BundleImport.id == import_id)).first()
    if r is None:
        raise HTTPException(404, "import not found")
    imp, b = r
    stages = s.scalars(select(BundleImportStage).where(BundleImportStage.import_id == imp.id)
                       .order_by(BundleImportStage.id)).all()
    errors = s.scalars(select(BundleImportError).where(BundleImportError.import_id == imp.id)
                       .order_by(BundleImportError.id)).all()
    files = s.scalars(select(BundleFile).where(BundleFile.import_id == imp.id).order_by(BundleFile.id)).all()
    job = s.get(Job, imp.job_id) if imp.job_id else None
    m = imp.manifest or {}
    rollback_check = None
    if b and b.status == "imported":
        try:
            rollback_check = {"allowed": True, **rb.check(s, b.id)}
        except rb.RollbackRefused as exc:
            rollback_check = {"allowed": False, "reason": str(exc)}
    return {**_row(r), "manifest": m, "signature_detail": imp.signature, "warnings": imp.warnings, "stats": imp.stats,
            "gap_report": imp.gap_report, "error_message": imp.error_message,
            "error_hint": HINTS.get(imp.error_code or ""), "archive_path": imp.archive_path, "notes": imp.notes,
            "providers": {k: {"dataset_version": v.get("dataset_version"), "from_state": v.get("from_state"),
                              "to_state": v.get("to_state"), "record_counts": v.get("record_counts"),
                              "schema": f"{v.get('schema')} {v.get('schema_version')}"}
                          for k, v in (m.get("providers") or {}).items()},
            "producer": m.get("producer"), "previous_sequence": m.get("previous_sequence"),
            "recovery": m.get("recovery"), "segment": m.get("segment"),
            "stages": [{"stage": st.stage, "status": st.status, "started_at": st.started_at, "finished_at": st.finished_at,
                        "records": st.records, "detail": st.detail} for st in stages],
            "errors": [{"id": e.id, "stage": e.stage, "code": e.code, "message": e.message, "file": e.file,
                        "line": e.line, "detail": e.detail, "at": e.at} for e in errors],
            "files": [{"path": f.path, "provider": f.provider, "sha256": f.sha256, "size": f.size, "records": f.records,
                       "status": f.status, "staged_records": f.staged_records} for f in files],
            "job": None if job is None else {"id": job.id, "status": job.status, "attempts": job.attempts,
                                             "max_attempts": job.max_attempts, "last_error": job.last_error},
            "rollback": rollback_check}


@router.get("/imports/{import_id}/log")
def import_log(import_id: int, _: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    """Chronological processing log: stages, errors and audit events."""
    entries = []
    for st in s.scalars(select(BundleImportStage).where(BundleImportStage.import_id == import_id)):
        if st.started_at:
            entries.append({"at": st.started_at, "level": "info", "message": f"{st.stage} started"})
        if st.finished_at:
            lvl = "error" if st.status == "failed" else "info"
            extra = f" ({st.records} records)" if st.records is not None else ""
            entries.append({"at": st.finished_at, "level": lvl, "message": f"{st.stage} {st.status}{extra}",
                            "detail": st.detail})
    for e in s.scalars(select(BundleImportError).where(BundleImportError.import_id == import_id)):
        entries.append({"at": e.at, "level": "error", "message": f"{e.code}: {e.message}", "detail": e.detail})
    for a in s.scalars(select(AuditEvent).where(AuditEvent.entity_type == "bundle_import",
                                                AuditEvent.entity_id == str(import_id))):
        entries.append({"at": a.at, "level": "audit", "message": f"{a.action} by {a.actor}", "detail": a.after})
    entries.sort(key=lambda e: e["at"])
    return entries


@router.post("/upload")
async def upload(file: UploadFile = File(...), p: Principal = Depends(require("bundles.import")),
                 s: Session = Depends(get_session)):
    name = Path(file.filename or "").name
    if not name.lower().endswith(".7z"):
        raise HTTPException(400, "only .7z bundle files are accepted")
    limit = settings.bundles.upload_max_mb * 1024 * 1024
    work = settings.path(settings.bundles.work_dir)
    work.mkdir(parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(prefix="upload-", suffix=".7z", dir=work)
    size = 0
    try:
        with open(fd, "wb") as out:
            while chunk := await file.read(1024 * 1024):
                size += len(chunk)
                if size > limit:
                    raise HTTPException(413, f"bundle exceeds bundles.upload_max_mb ({settings.bundles.upload_max_mb} MB)")
                out.write(chunk)
        imp = importer.create_import(s, Path(tmp), file_name=name, source="upload", operator=p.username, move=True)
        s.commit()
    finally:
        Path(tmp).unlink(missing_ok=True)
    return {"import_id": imp.id, "job_id": imp.job_id}


@router.post("/scan")
def scan_intake(p: Principal = Depends(require("bundles.import")), s: Session = Depends(get_session)):
    job = queue.enqueue(s, "intake_scan", {}, priority=5, idempotency_key="intake_scan:manual", created_by=p.username)
    s.commit()
    return {"job_id": job.id}


@router.post("/imports/{import_id}/retry")
def retry(import_id: int, p: Principal = Depends(require("bundles.import")), s: Session = Depends(get_session)):
    try:
        imp = importer.retry_import(s, import_id, p.username)
    except (ValueError, LookupError) as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"import_id": imp.id, "job_id": imp.job_id}


class RollbackIn(BaseModel):
    reason: str


@router.get("/{bundle_id}/rollback")
def rollback_preview(bundle_id: str, _: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    try:
        return {"allowed": True, **rb.check(s, bundle_id)}
    except rb.RollbackRefused as exc:
        return {"allowed": False, "reason": str(exc)}


@router.post("/{bundle_id}/rollback")
def rollback(bundle_id: str, body: RollbackIn, p: Principal = Depends(require("bundles.rollback")),
             s: Session = Depends(get_session)):
    if len(body.reason.strip()) < 5:
        raise HTTPException(400, "a reason is required for a rollback")
    try:
        out = rb.rollback(s, bundle_id, actor=p.username, reason=body.reason.strip())
    except rb.RollbackRefused as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    affected = set(out.pop("affected_vulnerability_ids"))
    m = rematch(vuln_ids=affected, cause=Cause("bundle", f"rollback:{bundle_id}")).as_dict() if affected else {}
    return {**out, "matching": m}


@router.get("/completeness")
def completeness(_: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    return coverage.intelligence_completeness(s)


@router.get("/sources")
def sources(_: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    return [{"provider": x.provider, "coverage": x.coverage, "dataset_version": x.dataset_version, "to_state": x.to_state,
             "last_bundle_id": x.last_bundle_id, "bundle_created_at": x.source_created_at, "updated_at": x.updated_at,
             "producer_id": x.producer_id} for x in s.scalars(select(SourceState).order_by(SourceState.provider))]


@router.get("/trust")
def trust(_: Principal = Depends(require("bundles.view")), s: Session = Depends(get_session)):
    path = settings.path(settings.bundles.trust_store)
    try:
        keys = load_trust_store(path)
    except Exception as exc:
        return {"path": str(path), "error": str(exc), "keys": []}
    usage = dict(s.execute(text("SELECT signing_key_id, count(*) FROM bundle GROUP BY 1")).all())
    return {"path": str(path),
            "keys": [{"key_id": k.key_id, "status": k.status, "fingerprint": k.fingerprint,
                      "not_before": k.not_before, "not_after": k.not_after, "revoked_at": k.revoked_at,
                      "comment": k.comment, "bundles_signed": usage.get(k.key_id, 0),
                      "refused": k.status == "revoked"} for k in keys.values()],
            "imported_with_revoked_keys": [kid for kid in usage if kid in keys and keys[kid].status == "revoked"]}

