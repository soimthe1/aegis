"""Bundle generation: export -> manifest -> sign -> 7z -> atomic dispatch (contract offline-bundle-v1)."""
from __future__ import annotations

import logging
import os
import shutil
import uuid
from contextlib import ExitStack
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import select, text, update
from sqlalchemy.orm import Session

from . import archive, providers
from .db import Database, advisory_lock
from .jobs import RetryLater
from .manifest import (bundle_file_name, build_manifest, checksums_text, manifest_bytes, sha256_file,
                       validate_manifest)
from .models import Bundle, ProviderState
from .providers.base import Selection
from .providers.nvd import parse_nvd_time
from .signing import load_private_key, sign_manifest
from .sync import provider_lock

log = logging.getLogger(__name__)
DISPATCHED = ("dispatched", "superseded")
BUILD_LOCK = "bundle-build"


class BundleError(RuntimeError):
    pass


# ---- queries ------------------------------------------------------------------------------------
def last_dispatched(session: Session, producer_id: str) -> Bundle | None:
    return session.scalars(select(Bundle).where(Bundle.producer_id == producer_id, Bundle.status.in_(DISPATCHED))
                           .order_by(Bundle.sequence.desc()).limit(1)).first()


def current_baseline(session: Session, producer_id: str) -> Bundle | None:
    return session.scalars(select(Bundle).where(Bundle.producer_id == producer_id, Bundle.status.in_(DISPATCHED),
                                                Bundle.bundle_type == "baseline")
                           .order_by(Bundle.sequence.desc()).limit(1)).first()


def dispatched_by_sequence(session: Session, producer_id: str, sequence: int) -> Bundle | None:
    return session.scalars(select(Bundle).where(Bundle.producer_id == producer_id, Bundle.sequence == sequence,
                                                Bundle.status.in_(DISPATCHED))).first()


def pending_transfer(session: Session, producer_id: str) -> list[Bundle]:
    return list(session.scalars(select(Bundle).where(Bundle.producer_id == producer_id, Bundle.status == "dispatched",
                                                     Bundle.transferred_at.is_(None)).order_by(Bundle.sequence)))


def nvd_to_state(b: Bundle) -> datetime:
    return parse_nvd_time(b.providers["nvd"]["to_state"]["last_modified"])


def allocate_sequence(session: Session, producer_id: str) -> int:
    """Next global sequence for the producer. Committed by the caller before use: never reused,
    even if the build later fails (a gap in numbers is harmless; previous_sequence chains bundles)."""
    return session.execute(text("""
        INSERT INTO producer_sequences (producer_id, last_sequence) VALUES (:p, 1)
        ON CONFLICT (producer_id) DO UPDATE SET last_sequence = producer_sequences.last_sequence + 1
        RETURNING last_sequence"""), {"p": producer_id}).scalar_one()


def recovery_plan(session: Session, producer_id: str, *, from_sequence: int | None = None,
                  from_timestamp: datetime | None = None) -> tuple[datetime, int | None, list[int]]:
    """Where a recovery delta starts: (nvd from_state, local change counter, covers_sequences).

    from_sequence N: production confirmed it imported bundle N, so start at N's to_state and
    cover every later dispatched sequence. from_timestamp T: start at T and cover every dispatched
    bundle whose NVD window ends after T.
    """
    if (from_sequence is None) == (from_timestamp is None):
        raise BundleError("recovery needs exactly one of from_sequence or from_timestamp")
    later = list(session.scalars(select(Bundle).where(Bundle.producer_id == producer_id,
                                                      Bundle.status.in_(DISPATCHED)).order_by(Bundle.sequence)))
    if from_sequence is not None:
        base = dispatched_by_sequence(session, producer_id, from_sequence)
        if base is None:
            raise BundleError(f"sequence {from_sequence} is not a dispatched bundle of producer {producer_id}")
        covers = [b.sequence for b in later if b.sequence > from_sequence]
        return nvd_to_state(base), base.data_snapshot_seq, covers
    ts = from_timestamp.astimezone(timezone.utc)
    covers = [b.sequence for b in later if nvd_to_state(b) > ts]
    return ts, None, covers  # a timestamp has no local change counter: the lastModified window decides


# ---- readiness ----------------------------------------------------------------------------------
def readiness(db: Database) -> dict:
    """What a bundle build needs, as {check: (ok, detail)}. Shown on the overview page."""
    s, checks = db.settings, {}
    try:
        load_private_key(s.secret(s.cfg.signing.private_key_env))
        checks["signing key"] = (True, s.cfg.signing.key_id)
    except Exception as exc:
        checks["signing key"] = (False, str(exc))
    try:
        checks["7-Zip"] = (True, archive.find_seven_zip(s.cfg.archive.seven_zip))
    except Exception as exc:
        checks["7-Zip"] = (False, str(exc))
    try:
        s.dispatch_dir.mkdir(parents=True, exist_ok=True)
        probe = s.dispatch_dir / f".probe-{uuid.uuid4().hex}"
        probe.write_bytes(b"")
        probe.unlink()
        checks["dispatch dir"] = (True, str(s.dispatch_dir))
    except Exception as exc:
        checks["dispatch dir"] = (False, f"{s.dispatch_dir}: {exc}")
    with db.session() as session:
        for name in providers.enabled(s):
            st = session.get(ProviderState, name)
            ok = bool(st and st.last_success_at) and (name != "nvd" or bool(st.baseline_complete))
            detail = "synced" if ok else ("no complete baseline sync yet" if st and st.last_success_at else "never synced")
            checks[f"{name} data"] = (ok, detail)
        base = current_baseline(session, s.cfg.producer.id)
        checks["baseline dispatched"] = (base is not None, f"#{base.sequence}" if base else "none yet")
    return checks


# ---- build --------------------------------------------------------------------------------------
def build_bundle(db: Database, kind: str, *, from_sequence: int | None = None, from_timestamp: datetime | None = None,
                 reason: str | None = None, job_id: int | None = None, allow_incomplete: bool = False,
                 force: bool = False) -> dict:
    """Build and dispatch one bundle. kind: baseline | delta | recovery. Returns a summary dict
    (status 'dispatched' or 'skipped'). Raises BundleError / ProviderValidationError on failure."""
    if kind not in ("baseline", "delta", "recovery"):
        raise BundleError(f"unknown bundle kind {kind!r}")
    s = db.settings
    if kind == "recovery":
        reason = (reason or "").strip()
        if not reason or len(reason) > 2000:
            raise BundleError("a recovery delta needs a reason (1-2000 characters)")
    # Fail fast on configuration problems, before anything is recorded.
    key = load_private_key(s.secret(s.cfg.signing.private_key_env))
    seven = archive.from_settings(s)
    names = providers.enabled(s)
    if "nvd" not in names:
        raise BundleError("providers.nvd must be enabled: it defines the bundle's coverage window")

    with ExitStack() as stack:
        if not stack.enter_context(advisory_lock(db.engine, BUILD_LOCK)):
            raise RetryLater("another bundle build is running", 60)
        for name in names:  # freeze provider data: syncs wait until the export is done
            if not stack.enter_context(advisory_lock(db.engine, provider_lock(name))):
                raise RetryLater(f"{name} sync in progress", 60)
        return _build(db, kind, names, key, seven, from_sequence, from_timestamp, reason, job_id,
                      allow_incomplete, force)


def _build(db, kind, names, key, seven, from_sequence, from_timestamp, reason, job_id, allow_incomplete, force):
    s = db.settings
    producer_id = s.cfg.producer.id
    bundle_type = "baseline" if kind == "baseline" else "delta"
    bundle_id = uuid.uuid4()
    created_at = datetime.now(timezone.utc).replace(microsecond=0)

    with db.session() as session:
        prev = last_dispatched(session, producer_id)
        baseline = None if kind == "baseline" else current_baseline(session, producer_id)
        if kind != "baseline" and baseline is None:
            raise BundleError("no baseline has been dispatched yet - generate a baseline first")
        nvd_state = session.get(ProviderState, "nvd")
        if nvd_state is None or nvd_state.cursor is None:
            raise BundleError("nvd has never been synchronized")
        if kind == "baseline" and not nvd_state.baseline_complete and not allow_incomplete:
            raise BundleError("nvd has no complete-corpus sync yet; a baseline must hold the whole corpus")
        covers: list[int] = []
        if kind == "baseline":
            selection = Selection(None, nvd_state.cursor, None)
        elif kind == "delta":
            selection = Selection(nvd_to_state(prev), nvd_state.cursor, prev.data_snapshot_seq)
        else:
            frm, since, covers = recovery_plan(session, producer_id, from_sequence=from_sequence,
                                               from_timestamp=from_timestamp)
            selection = Selection(frm, nvd_state.cursor, since)
        if selection.from_state is not None and selection.from_state > selection.to_state:
            raise BundleError("from_state is after the current NVD cursor")
        row = Bundle(id=bundle_id, producer_id=producer_id, bundle_type=bundle_type, is_recovery=kind == "recovery",
                     recovery_reason=reason if kind == "recovery" else None, covers_sequences=covers,
                     status="building", key_id=s.cfg.signing.key_id, job_id=job_id, created_at=created_at)
        session.add(row)
        prev_sequence = prev.sequence if prev else None
        prev_versions = {n: p.get("dataset_version") for n, p in (prev.providers or {}).items()} if prev else {}

    work = s.work_dir / str(bundle_id)
    staging = work / "staging"
    dispatched: list[Path] = []
    try:
        staging.mkdir(parents=True)
        provider_entries, files = {}, []
        with db.session() as session:
            # Local change high-water mark for the next delta. Provider data is locked: no writer can
            # draw a number from nvd_change_seq until this export is done.
            snapshot_seq = session.execute(text(
                "SELECT CASE WHEN is_called THEN last_value ELSE 0 END FROM nvd_change_seq")).scalar_one()
            for name in names:
                p = providers.get(s, name)
                export = p.write_data_files(session, staging, selection if p.coverage == "incremental" else None)
                provider_entries[name] = p.manifest_entry(export)
                files += export.files

        if (kind == "delta" and not force and s.cfg.bundles.skip_empty_delta
                and provider_entries["nvd"]["record_counts"]["total"] == 0
                and all(prev_versions.get(n) == e["dataset_version"] for n, e in provider_entries.items() if n != "nvd")):
            with db.session() as session:
                session.delete(session.get(Bundle, bundle_id))
            log.info("delta skipped: nothing changed since the last dispatched bundle")
            return {"status": "skipped", "reason": "nothing changed since the last dispatched bundle"}

        with db.session() as session:
            sequence = allocate_sequence(session, producer_id)
            b = session.get(Bundle, bundle_id)
            b.sequence, b.previous_sequence = sequence, prev_sequence
            b.baseline_id = bundle_id if kind == "baseline" else baseline.id
            b.baseline_sequence = sequence if kind == "baseline" else baseline.sequence
            b.data_snapshot_seq, b.providers, b.files = snapshot_seq, provider_entries, files
            baseline_id, baseline_sequence = b.baseline_id, b.baseline_sequence

        recovery = {"is_recovery": kind == "recovery", "reason": reason if kind == "recovery" else None,
                    "covers_sequences": covers}
        manifest = build_manifest(bundle_id=str(bundle_id), bundle_type=bundle_type, sequence=sequence,
                                  previous_sequence=prev_sequence, baseline_id=str(baseline_id),
                                  baseline_sequence=baseline_sequence, created_at=created_at, producer_id=producer_id,
                                  providers=provider_entries, files=files, recovery=recovery)
        validate_manifest(manifest)
        mbytes = manifest_bytes(manifest)
        (staging / "manifest.json").write_bytes(mbytes)
        (staging / "manifest.sig").write_bytes(sign_manifest(mbytes, key, s.cfg.signing.key_id))
        (staging / "checksums.sha256").write_text(
            checksums_text([("manifest.json", sha256_file(staging / "manifest.json"))]
                           + [(f["path"], f["sha256"]) for f in files]), encoding="utf-8", newline="\n")

        name = bundle_file_name(created_at, sequence, bundle_type)
        archive_path = work / name
        members = ["manifest.json", "manifest.sig", "checksums.sha256"] + (["data"] if files else [])
        seven.create(archive_path, staging, members, s.cfg.archive.compression_level)
        _check_archive(seven, archive_path, files)
        digest, size = sha256_file(archive_path), archive_path.stat().st_size
        with db.session() as session:
            b = session.get(Bundle, bundle_id)
            b.status, b.file_name, b.size, b.archive_sha256 = "ready", name, size, digest
            b.manifest = mbytes.decode("utf-8")

        dispatched = _dispatch(s.dispatch_dir, archive_path, name, digest)
        with db.session() as session:
            b = session.get(Bundle, bundle_id)
            b.status, b.dispatched_at = "dispatched", datetime.now(timezone.utc)
            if kind == "baseline":  # earlier bundles nobody transferred are no longer needed
                session.execute(update(Bundle).where(
                    Bundle.producer_id == producer_id, Bundle.status == "dispatched",
                    Bundle.transferred_at.is_(None), Bundle.sequence < sequence).values(status="superseded"))
        summary = {"status": "dispatched", "bundle_id": str(bundle_id), "sequence": sequence,
                   "previous_sequence": prev_sequence, "type": bundle_type, "recovery": kind == "recovery",
                   "file": str(s.dispatch_dir / name), "size": size, "sha256": digest,
                   "records": {n: e["record_counts"]["total"] for n, e in provider_entries.items()}}
        log.info("bundle dispatched", extra=summary)
        return summary
    except Exception as exc:
        for p in dispatched:
            p.unlink(missing_ok=True)
        with db.session() as session:
            b = session.get(Bundle, bundle_id)
            if b is not None:
                b.status, b.error = "failed", f"{type(exc).__name__}: {exc}"[:4000]
        log.error("bundle failed", extra={"bundle_id": str(bundle_id), "error": str(exc)})
        raise
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _check_archive(seven: archive.SevenZip, path: Path, files: list[dict]) -> None:
    """Re-list the archive: exactly the expected entries, forward-slash paths only."""
    expected = {"manifest.json", "manifest.sig", "checksums.sha256"} | {f["path"] for f in files}
    entries = seven.list(path)
    got = {e.path for e in entries if not e.is_dir}
    if got != expected:
        raise BundleError(f"archive content mismatch: missing {sorted(expected - got)}, extra {sorted(got - expected)}")


def _dispatch(dispatch_dir: Path, archive_path: Path, name: str, digest: str) -> list[Path]:
    """Sidecar first, then the archive; both written as .partial and renamed, never overwritten."""
    dispatch_dir.mkdir(parents=True, exist_ok=True)
    final, sidecar = dispatch_dir / name, dispatch_dir / f"{name}.sha256"
    if final.exists() or sidecar.exists():
        raise BundleError(f"{final} already exists in the dispatch directory")
    done: list[Path] = []
    try:
        tmp = sidecar.with_name(sidecar.name + ".partial")
        tmp.write_text(f"{digest}  {name}\n", encoding="utf-8", newline="\n")
        os.replace(tmp, sidecar)
        done.append(sidecar)
        tmp = final.with_name(final.name + ".partial")
        shutil.move(str(archive_path), tmp)
        if sha256_file(tmp) != digest:  # copy across file systems must not corrupt the bundle
            raise BundleError("archive changed while moving to the dispatch directory")
        os.replace(tmp, final)
        done.append(final)
        return done
    except Exception:
        for p in done + [final.with_name(final.name + ".partial"), sidecar.with_name(sidecar.name + ".partial")]:
            p.unlink(missing_ok=True)
        raise


def mark_transferred(db: Database, bundle_id: uuid.UUID, user: str) -> bool:
    with db.session() as session:
        b = session.get(Bundle, bundle_id)
        if b is None or b.status not in DISPATCHED or b.transferred_at is not None:
            return False
        b.transferred_at, b.transferred_by = datetime.now(timezone.utc), user[:64]
        return True

