"""Runs one provider synchronization and keeps provider_state / sync_runs up to date."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import select

from . import providers
from .db import Database, advisory_lock
from .jobs import RetryLater
from .models import ProviderState, SyncRun
from .providers.base import ProviderValidationError, StoreResult

log = logging.getLogger(__name__)
MODES = ("auto", "baseline", "incremental", "reconcile")


class SourceMismatch(ValueError):
    """A live sync on fixture data or the reverse. Permanent: only a config change or another database fixes it."""


def provider_lock(name: str) -> str:
    """Held by a sync while it writes and by bundle builds while they read the provider's data."""
    return f"provider-data:{name}"


def get_state(session, name: str) -> ProviderState:
    state = session.get(ProviderState, name)
    if state is None:
        state = ProviderState(provider=name)
        session.add(state)
        session.flush()
    return state


def run_sync(db: Database, name: str, mode: str = "auto", *, since: datetime | None = None,
             until: datetime | None = None, job_id: int | None = None, provider=None) -> dict:
    """Synchronize one provider. Raises on failure (after recording it); RetryLater if busy."""
    if mode not in MODES:
        raise ValueError(f"mode must be one of {MODES}")
    provider = provider or providers.get(db.settings, name)
    with advisory_lock(db.engine, provider_lock(name)) as got:
        if not got:
            raise RetryLater(f"{name}: another sync or bundle build is using this provider", 60)
        try:
            return _run(db, provider, mode, since, until, job_id)
        finally:
            provider.close()


def _run(db: Database, provider, mode: str, since, until, job_id) -> dict:
    name = provider.name
    source = provider.conf.mode
    with db.session() as s:
        state = get_state(s, name)
        if state.source and state.source != source:
            raise SourceMismatch(
                f"{name}: this database holds {state.source} data; a {source} sync would mix the two (cursors move, "
                f"bundles would claim coverage they do not contain). Use providers.{name}.mode: {state.source}, "
                "or a separate database for the other source.")
        if provider.coverage == "snapshot":
            mode = "snapshot"
        elif since is not None:
            mode = "incremental"
        elif mode == "auto":
            mode = "baseline" if state.cursor is None else "incremental"
        if mode == "incremental" and since is None and state.cursor is None:
            raise ValueError(f"{name}: no cursor yet - run a baseline sync first (or pass --since)")
        cursor_from = since or state.cursor
        state.last_attempt_at = datetime.now(timezone.utc)
        run = SyncRun(provider=name, mode=mode, status="running", job_id=job_id, started_at=state.last_attempt_at,
                      cursor_from=cursor_from if mode == "incremental" else None)
        s.add(run)
        s.flush()
        run_id = run.id
    log.info("sync started", extra={"provider": name, "mode": mode, "run_id": run_id})

    totals, fetched, cursor, dataset_version = StoreResult(), 0, None, None
    try:
        if mode in ("baseline", "snapshot"):
            chunks = provider.fetch_baseline()
        elif mode == "reconcile":
            lookback = provider.conf.reconcile.lookback_days
            # Reconciliation re-reads the source without moving the cursor (see the loop below).
            chunks = provider.fetch_baseline() if lookback == 0 else provider.fetch_incremental(
                datetime.now(timezone.utc) - timedelta(days=lookback))
        elif until is not None:
            chunks = provider.fetch_incremental(cursor_from, until)
        else:
            chunks = provider.fetch_incremental(cursor_from)
        for chunk in chunks:
            provider.validate(chunk)
            with db.session() as s:
                run = s.get(SyncRun, run_id)
                totals.add(provider.store(s, chunk, run, reconcile=(mode == "reconcile")))
                fetched += len(chunk.records) or (chunk.meta.get("records", 0) if chunk.file else 0)
                if chunk.meta.get("dataset_version"):
                    dataset_version = chunk.meta["dataset_version"]
                if chunk.cursor is not None:
                    cursor = chunk.cursor
                    if mode in ("baseline", "incremental"):
                        # Progress is durable per completed window: a later failure resumes from here.
                        get_state(s, name).cursor = cursor
                run.fetched, run.new, run.modified = fetched, totals.new, totals.modified
                run.unchanged, run.drift, run.cursor_to = totals.unchanged, totals.drift, cursor
    except Exception as exc:
        _record_failure(db, name, run_id, exc, provider.http_retries)
        raise

    with db.session() as s:
        run, state = s.get(SyncRun, run_id), get_state(s, name)
        now = datetime.now(timezone.utc)
        run.status, run.finished_at, run.retries = "succeeded", now, provider.http_retries
        run.dataset_version = dataset_version or (cursor.isoformat() if cursor else None)
        state.last_success_at = now
        state.source = source
        state.consecutive_failures = 0
        state.validation_status = "valid"
        state.last_error = None
        state.last_run_new, state.last_run_modified = totals.new, totals.modified
        state.last_run_retries = provider.http_retries
        if dataset_version:
            state.dataset_version = dataset_version
        elif state.cursor:
            state.dataset_version = state.cursor.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        if mode == "baseline" or (mode == "reconcile" and provider.conf.reconcile.lookback_days == 0):
            state.baseline_complete = True
        if mode == "reconcile":
            state.last_reconcile_at, state.last_reconcile_drift = now, totals.drift
        summary = {"provider": name, "mode": mode, "run_id": run_id, "fetched": fetched, "new": totals.new,
                   "modified": totals.modified, "unchanged": totals.unchanged, "drift": totals.drift,
                   "retries": provider.http_retries, "dataset_version": state.dataset_version}
    log.info("sync finished", extra=summary)
    return summary


def _record_failure(db: Database, name: str, run_id: int, exc: Exception, retries: int) -> None:
    message = f"{type(exc).__name__}: {exc}"[:2000]
    with db.session() as s:
        run, state = s.get(SyncRun, run_id), get_state(s, name)
        run.status, run.finished_at, run.error, run.retries = "failed", datetime.now(timezone.utc), message, retries
        state.total_failures += 1
        state.consecutive_failures += 1
        state.last_run_retries = retries
        state.last_error = message
        if isinstance(exc, ProviderValidationError):
            state.validation_status = "invalid"
    log.error("sync failed", extra={"provider": name, "run_id": run_id, "error": message})


def recent_runs(session, name: str | None = None, limit: int = 50) -> list[SyncRun]:
    q = select(SyncRun).order_by(SyncRun.id.desc()).limit(limit)
    if name:
        q = q.where(SyncRun.provider == name)
    return list(session.scalars(q))
