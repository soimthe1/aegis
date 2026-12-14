"""
Worker process: runs queued jobs and (in exactly one worker, via a PostgreSQL advisory lock) the
scheduler that enqueues periodic work.

    python -m app.worker            (dev: started by scripts/dev.ps1; prod: the `worker` container)

Graceful stop on SIGINT/SIGTERM: the current job finishes, nothing new is claimed. A killed worker
is harmless: its lease expires and recover_stuck() requeues the job.
"""
from __future__ import annotations

import logging
import os
import signal
import socket
import threading
import time
import uuid
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, text

from app.bootstrap import bootstrap
from app.config import settings
from app.db import engine, new_session, session_scope
from app.jobs import queue
from app.jobs.registry import HANDLERS, JobContext, load_handlers
from app.logging_setup import setup_logging
from app.models import ReportSchedule, SchedulerState, WorkerHeartbeat

log = logging.getLogger("app.worker")
SCHEDULER_LOCK = 7_401_100
_stop = threading.Event()


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ---------------------------------------------------------------------------------------------
# scheduler
# ---------------------------------------------------------------------------------------------
def periodic_tasks() -> list[tuple[str, int, str, dict, int]]:
    """(name, interval seconds, job kind, payload, priority)."""
    cfg = settings
    tasks = [
        ("intake_scan", cfg.bundles.intake_scan_seconds, "intake_scan", {}, 20),
        ("alerts", cfg.alerts.evaluate_minutes * 60, "alerts_evaluate", {}, 80),
        ("maintenance_exceptions", 3600, "maintenance", {"task": "exceptions"}, 60),
        ("metrics", 3600, "maintenance", {"task": "metrics"}, 90),
        ("retention", 24 * 3600, "maintenance", {"task": "retention"}, 150),
        ("reconciliation", cfg.matching.reconciliation_interval_hours * 3600, "reconciliation",
         {"trigger": "schedule"}, 120),
        ("report_schedules", 300, "report_schedules", {}, 100),
    ]
    if cfg.inventory_files.enabled:
        tasks.append(("inventory_scan", cfg.inventory_files.scan_seconds, "inventory_scan", {}, 30))
    return tasks


def schedule_due() -> int:
    enqueued = 0
    with session_scope() as s:
        for name, interval, kind, payload, priority in periodic_tasks():
            st = s.get(SchedulerState, name)
            if st is None:
                # first start: reconciliation waits one interval, everything else runs now
                first = _now() + timedelta(seconds=interval) if name == "reconciliation" else _now()
                st = SchedulerState(name=name, next_due_at=first)
                s.add(st)
            if st.next_due_at and st.next_due_at > _now():
                continue
            queue.enqueue(s, kind, payload, priority=priority, idempotency_key=f"sched:{name}")
            st.last_enqueued_at, st.next_due_at = _now(), _now() + timedelta(seconds=interval)
            enqueued += 1
    return enqueued


# ---------------------------------------------------------------------------------------------
# periodic job handlers that live here because they are scheduling concerns
# ---------------------------------------------------------------------------------------------
from app.jobs.registry import handler  # noqa: E402


@handler("intake_scan")
def intake_scan(ctx: JobContext, payload: dict) -> dict:
    """Pick up *.7z files from the watched intake directory once they are complete (unchanged for 15 s)."""
    from app.bundles.importer import create_import
    intake = settings.path(settings.bundles.intake_dir)
    intake.mkdir(parents=True, exist_ok=True)
    queued = []
    for f in sorted(intake.iterdir()):
        if not f.is_file() or f.suffix.lower() != ".7z" or f.name.startswith("."):
            continue
        age = time.time() - f.stat().st_mtime
        if age < 15:
            continue                                  # still being copied
        with session_scope() as s:
            imp = create_import(s, f, file_name=f.name, source="intake", operator="intake-watcher", move=True)
            queued.append(imp.id)
        log.info("bundle picked up from intake", extra={"file": f.name, "import_id": queued[-1]})
    return {"queued_imports": queued}


@handler("report_schedules")
def report_schedules(ctx: JobContext, payload: dict) -> dict:
    from app.reports.jobs import queue_report, next_run
    started = []
    with session_scope() as s:
        for sch in s.scalars(select(ReportSchedule).where(ReportSchedule.enabled)):
            if sch.next_run_at is None:
                sch.next_run_at = next_run(sch, _now())
                continue
            if sch.next_run_at <= _now():
                run = queue_report(s, sch.template, sch.format, {}, requested_by=f"schedule:{sch.id}", schedule_id=sch.id)
                sch.last_run_at, sch.next_run_at = _now(), next_run(sch, _now())
                started.append(run.id)
    return {"report_runs": started}


# ---------------------------------------------------------------------------------------------
# worker loop
# ---------------------------------------------------------------------------------------------
class Heartbeat(threading.Thread):
    """Extends the lease of the running job and the worker's own heartbeat row."""

    def __init__(self, worker_id: str):
        super().__init__(daemon=True, name="heartbeat")
        self.worker_id = worker_id
        self.job_id: int | None = None
        self.ctx: JobContext | None = None
        self.scheduler = False

    def run(self) -> None:
        while not _stop.is_set():
            try:
                with session_scope() as s:
                    hb = s.get(WorkerHeartbeat, self.worker_id)
                    if hb is None:
                        hb = WorkerHeartbeat(worker_id=self.worker_id, hostname=socket.gethostname())
                        s.add(hb)
                    # database clock, not this host's: ages are computed with the database's now()
                    hb.beat_at, hb.current_job_id, hb.is_scheduler = func.now(), self.job_id, self.scheduler
                if self.job_id is not None:
                    s2 = new_session()
                    try:
                        if not queue.heartbeat(s2, self.job_id, self.worker_id) and self.ctx:
                            self.ctx.lease_lost.set()
                            log.error("lease lost for running job", extra={"job_id": self.job_id})
                    finally:
                        s2.close()
            except Exception:
                log.exception("heartbeat failed")
            _stop.wait(settings.worker.heartbeat_seconds)


def run_one(worker_id: str, hb: Heartbeat, job_id: int | None = None, kinds: list[str] | None = None,
            exclude: list[str] | None = None) -> bool:
    """Claim and run one job (the next due one, or exactly `job_id`). False if nothing was claimed."""
    s = new_session()
    try:
        job = queue.claim(s, worker_id, job_id=job_id, kinds=kinds, exclude=exclude)
    finally:
        s.close()
    if job is None:
        return False
    fn = HANDLERS.get(job.kind)
    ctx = JobContext(job_id=job.id, worker_id=worker_id, attempt=job.attempts)
    hb.job_id, hb.ctx = job.id, ctx
    started = time.monotonic()
    log.info("job started", extra={"job_id": job.id, "kind": job.kind, "attempt": job.attempts})
    s = new_session()
    try:
        if fn is None:
            raise queue.PermanentJobError(f"no handler for job kind {job.kind!r}")
        result = fn(ctx, job.payload or {})
        queue.complete(s, job.id, worker_id, result if isinstance(result, dict) else {"result": result})
        log.info("job succeeded", extra={"job_id": job.id, "kind": job.kind,
                                          "seconds": round(time.monotonic() - started, 2)})
    except queue.PermanentJobError as exc:
        queue.fail(s, job.id, worker_id, str(exc), retryable=False)
        log.warning("job failed permanently", extra={"job_id": job.id, "kind": job.kind, "error": str(exc)})
    except Exception as exc:
        outcome = queue.fail(s, job.id, worker_id, queue.format_error(exc))
        log.exception("job failed", extra={"job_id": job.id, "kind": job.kind, "outcome": outcome})
    finally:
        s.close()
        hb.job_id, hb.ctx = None, None
    return True


def main() -> None:
    setup_logging("worker")
    load_handlers()
    bootstrap()
    worker_id = f"{socket.gethostname()}-{os.getpid()}-{uuid.uuid4().hex[:6]}"
    for sig in (signal.SIGINT, signal.SIGTERM):
        signal.signal(sig, lambda *_: _stop.set())
    hb = Heartbeat(worker_id)
    hb.start()
    # Scheduler leadership: a session-level advisory lock held on a dedicated connection.
    lock_conn = engine().connect()
    is_scheduler = bool(lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"), {"k": SCHEDULER_LOCK}).scalar())
    lock_conn.commit()
    hb.scheduler = is_scheduler
    log.info("worker started", extra={"worker_id": worker_id, "scheduler": is_scheduler,
                                      "handlers": sorted(HANDLERS)})
    last_recover = last_schedule = last_leader_check = 0.0
    while not _stop.is_set():
        try:
            now = time.monotonic()
            if now - last_recover > 60:
                with session_scope() as s:
                    queue.recover_stuck(s)
                last_recover = now
            if not is_scheduler and now - last_leader_check > 60:      # take over if the scheduler died
                is_scheduler = bool(lock_conn.execute(text("SELECT pg_try_advisory_lock(:k)"),
                                                      {"k": SCHEDULER_LOCK}).scalar())
                lock_conn.commit()
                hb.scheduler, last_leader_check = is_scheduler, now
                if is_scheduler:
                    log.info("this worker took over scheduling")
            if is_scheduler and now - last_schedule > 10:
                schedule_due()
                last_schedule = now
            if not run_one(worker_id, hb):
                _stop.wait(settings.worker.poll_seconds)
        except Exception:
            log.exception("worker loop error; continuing")
            _stop.wait(5)
    log.info("worker stopping", extra={"worker_id": worker_id})
    try:
        with session_scope() as s:
            hb_row = s.get(WorkerHeartbeat, worker_id)
            if hb_row:
                s.delete(hb_row)
        lock_conn.close()
    except Exception:
        pass


if __name__ == "__main__":
    main()
