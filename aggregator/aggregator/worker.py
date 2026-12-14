"""Worker process: claims jobs, keeps leases alive, recovers stuck jobs and (if it holds the
scheduler lock) enqueues scheduled work. Run several for redundancy; only one schedules."""
from __future__ import annotations

import logging
import os
import signal
import socket
import threading
import time
import uuid
from datetime import datetime, timezone

from sqlalchemy import text

from .bundles import BundleError, build_bundle
from .db import Database, current_revision, head_revision, lock_key
from .jobs import ClaimedJob, JobQueue, RetryLater
from .logs import request_id
from .providers.base import ProviderValidationError
from .scheduler import SCHEDULER_LOCK, tick
from .signing import SigningError
from .sync import run_sync

log = logging.getLogger(__name__)
# Retrying cannot fix these. ProviderValidationError (a ValueError) is retried: the source may be fixed.
PERMANENT = (BundleError, SigningError, ValueError, KeyError)


def _ts(value: str | None) -> datetime | None:
    return datetime.fromisoformat(value.replace("Z", "+00:00")) if value else None


def execute(db: Database, job: ClaimedJob) -> dict:
    p = job.payload
    if job.kind == "sync":
        return run_sync(db, p["provider"], p.get("mode", "auto"), since=_ts(p.get("since")),
                        until=_ts(p.get("until")), job_id=job.id)
    if job.kind == "bundle":
        return build_bundle(db, p["type"], from_sequence=p.get("from_sequence"),
                            from_timestamp=_ts(p.get("from_timestamp")), reason=p.get("reason"), job_id=job.id,
                            force=bool(p.get("force")))
    raise ValueError(f"unknown job kind {job.kind!r}")


class Worker:
    def __init__(self, db: Database) -> None:
        self.db = db
        self.conf = db.settings.cfg
        self.queue = JobQueue(db.engine, self.conf.jobs)
        self.id = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
        self.stop = threading.Event()
        self.current_job: int | None = None
        self.is_scheduler = False
        self._sched_conn = None

    # ---- lifecycle ------------------------------------------------------------------------------
    def wait_for_migrations(self) -> None:
        head = head_revision()
        while not self.stop.is_set():
            try:
                with self.db.engine.connect() as c:
                    if current_revision(c) == head:
                        return
                log.warning("database not at migration head yet; waiting", extra={"head": head})
            except Exception as exc:
                log.warning("database not reachable; waiting", extra={"error": str(exc)})
            self.stop.wait(5)

    def run(self) -> None:
        for sig in (signal.SIGINT, getattr(signal, "SIGTERM", None)):
            if sig is not None:
                signal.signal(sig, lambda *_: self.stop.set())
        self.wait_for_migrations()
        self._beat()
        hb = threading.Thread(target=self._heartbeat_loop, name="heartbeat", daemon=True)
        hb.start()
        log.info("worker started", extra={"worker_id": self.id})
        last_recover = last_tick = 0.0
        try:
            while not self.stop.is_set():
                now = time.monotonic()
                if now - last_recover >= self.conf.jobs.recover_every_seconds:
                    self._safe(self._recover)
                    last_recover = now
                if self.conf.worker.scheduler_enabled and now - last_tick >= self.conf.worker.scheduler_tick_seconds:
                    self._safe(self._schedule)
                    last_tick = now
                if not self._safe(self.run_once):
                    self.stop.wait(self.conf.jobs.poll_seconds)
        finally:
            self._release_scheduler()
            self._safe(self._unregister)
            log.info("worker stopped", extra={"worker_id": self.id})

    def _safe(self, fn):
        try:
            return fn()
        except Exception:
            log.exception("worker loop error")
            return None

    # ---- jobs -----------------------------------------------------------------------------------
    def run_once(self) -> bool:
        job = self.queue.claim(self.id)
        if job is None:
            return False
        self.current_job = job.id
        token = request_id.set(f"job-{job.id}")
        log.info("job started", extra={"job_id": job.id, "kind": job.kind, "attempt": job.attempts})
        try:
            result = execute(self.db, job)
        except RetryLater as exc:
            self.queue.defer(job.id, self.id, exc.delay_seconds, str(exc))
            log.info("job deferred", extra={"job_id": job.id, "reason": str(exc)})
        except Exception as exc:
            permanent = isinstance(exc, PERMANENT) and not isinstance(exc, ProviderValidationError)
            status = self.queue.fail(job.id, self.id, f"{type(exc).__name__}: {exc}", permanent=permanent)
            log.error("job failed", extra={"job_id": job.id, "new_status": status, "error": str(exc)})
        else:
            self.queue.complete(job.id, self.id, result)
            log.info("job succeeded", extra={"job_id": job.id})
        finally:
            self.current_job = None
            request_id.reset(token)
        return True

    def _recover(self) -> None:
        n = self.queue.recover_stuck()
        if n:
            log.warning("recovered jobs with expired leases", extra={"count": n})

    # ---- heartbeat ------------------------------------------------------------------------------
    def _beat(self) -> None:
        with self.db.engine.begin() as c:
            c.execute(text("""
                INSERT INTO workers (id, hostname, pid, started_at, heartbeat_at, current_job_id, is_scheduler)
                VALUES (:id, :h, :pid, now(), now(), :job, :sch)
                ON CONFLICT (id) DO UPDATE SET heartbeat_at = now(), current_job_id = :job, is_scheduler = :sch"""),
                {"id": self.id, "h": socket.gethostname()[:128], "pid": os.getpid(), "job": self.current_job,
                 "sch": self.is_scheduler})
            # Forget workers that have been silent for a day.
            c.execute(text("DELETE FROM workers WHERE heartbeat_at < now() - interval '1 day'"))
        if self.current_job is not None and not self.queue.heartbeat(self.current_job, self.id):
            log.warning("lost the lease of the running job", extra={"job_id": self.current_job})

    def _heartbeat_loop(self) -> None:
        interval = min(self.conf.worker.heartbeat_seconds, max(self.conf.jobs.lease_seconds // 3, 1))
        while not self.stop.wait(interval):
            self._safe(self._beat)

    def _unregister(self) -> None:
        with self.db.engine.begin() as c:
            c.execute(text("DELETE FROM workers WHERE id = :id"), {"id": self.id})

    # ---- scheduler ------------------------------------------------------------------------------
    def _schedule(self) -> None:
        if not self.is_scheduler:
            # Session-level advisory lock on a dedicated connection: held while this worker lives.
            conn = self.db.engine.connect()
            if conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": lock_key(SCHEDULER_LOCK)}).scalar():
                conn.commit()
                self._sched_conn, self.is_scheduler = conn, True
                log.info("this worker is now the scheduler", extra={"worker_id": self.id})
            else:
                conn.close()
                return
        try:
            self._sched_conn.execute(text("SELECT 1"))  # still connected = still holding the lock
            self._sched_conn.commit()
        except Exception:
            self._release_scheduler()
            raise
        tick(self.db, self.queue, datetime.now(timezone.utc))

    def _release_scheduler(self) -> None:
        if self._sched_conn is not None:
            try:
                self._sched_conn.invalidate()  # really close it: a pooled connection would keep the lock
                self._sched_conn.close()
            except Exception:
                pass
        self._sched_conn, self.is_scheduler = None, False
