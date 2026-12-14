"""
Durable PostgreSQL job queue.

- enqueue: idempotency_key is unique among queued/running jobs, so enqueuing the same work twice
  returns the existing job instead of creating a duplicate.
- claim: `FOR UPDATE SKIP LOCKED`, so any number of workers can poll without blocking each other.
- lease + heartbeat: a running job owns a lease that its worker extends; if the worker dies the
  lease expires and `recover_stuck` puts the job back in the queue (or fails it after max_attempts).
- retries use exponential backoff. Handlers must be idempotent; everything in this app is.
"""
from __future__ import annotations

import logging
import traceback
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.models import Job

log = logging.getLogger("app.jobs")

ACTIVE = ("queued", "running")


class PermanentJobError(Exception):
    """Raise from a handler when retrying cannot help (bad input, rejected bundle)."""


def now() -> datetime:
    return datetime.now(timezone.utc)


def enqueue(session: Session, kind: str, payload: dict | None = None, *, priority: int = 100,
            run_after: datetime | None = None, idempotency_key: str | None = None, max_attempts: int | None = None,
            created_by: str = "system") -> Job:
    """Add a job (in the caller's transaction). Returns the already-active job for the same key."""
    if idempotency_key:
        existing = session.scalar(select(Job).where(Job.idempotency_key == idempotency_key,
                                                    Job.status.in_(ACTIVE)))
        if existing:
            return existing
    # Job times are compared with the DATABASE clock (claim, recover_stuck), so they are set from it too;
    # an application host clock ahead of the database would otherwise delay new jobs.
    job = Job(kind=kind, payload=payload or {}, priority=priority, run_after=run_after or func.now(),
              idempotency_key=idempotency_key, max_attempts=max_attempts or settings.worker.max_attempts,
              created_by=created_by)
    try:
        with session.begin_nested():
            session.add(job)
            session.flush()
    except IntegrityError:                     # lost a race with another enqueuer
        existing = session.scalar(select(Job).where(Job.idempotency_key == idempotency_key,
                                                    Job.status.in_(ACTIVE)))
        if existing is None:
            raise
        return existing
    return job


def claim(session: Session, worker_id: str, kinds: list[str] | None = None, job_id: int | None = None,
          exclude: list[str] | None = None) -> Job | None:
    """Claim the next due job, or (job_id) exactly that job if it is still queued - used by the CLI's
    `import-bundle --now` so it never runs a job a worker has already taken."""
    lease = settings.worker.lease_seconds
    kind_filter = ("AND kind = ANY(:kinds)" if kinds else "") + (" AND NOT kind = ANY(:exclude)" if exclude else "")
    id_filter = "AND id = :job_id" if job_id is not None else "AND run_after <= now()"
    row = session.execute(text(f"""
        UPDATE job SET status = 'running', lease_owner = :worker, attempts = attempts + 1,
               lease_expires_at = now() + make_interval(secs => :lease), heartbeat_at = now(),
               started_at = COALESCE(started_at, now())
        WHERE id = (SELECT id FROM job WHERE status = 'queued' {id_filter} {kind_filter}
                    ORDER BY priority, run_after, id FOR UPDATE SKIP LOCKED LIMIT 1)
        RETURNING id"""), {"worker": worker_id, "lease": lease, "kinds": kinds, "job_id": job_id,
                                   "exclude": exclude}).first()
    session.commit()
    if row is None:
        return None
    return session.get(Job, row[0], populate_existing=True)


def heartbeat(session: Session, job_id: int, worker_id: str) -> bool:
    """Extend the lease. False means the lease was lost (job recovered by someone else)."""
    result = session.execute(update(Job).where(Job.id == job_id, Job.lease_owner == worker_id,
                                               Job.status == "running")
                             .values(heartbeat_at=func.now(),        # database clock, like claim/recover_stuck
                                     lease_expires_at=func.now() + timedelta(seconds=settings.worker.lease_seconds)))
    session.commit()
    return result.rowcount == 1


def set_progress(session: Session, job_id: int, progress: dict) -> None:
    session.execute(update(Job).where(Job.id == job_id).values(progress=progress))
    session.commit()


def complete(session: Session, job_id: int, worker_id: str, result: dict | None = None) -> None:
    session.execute(update(Job).where(Job.id == job_id, Job.lease_owner == worker_id)
                    .values(status="succeeded", result=result or {}, finished_at=now(), lease_owner=None,
                            lease_expires_at=None, last_error=None))
    session.commit()


def fail(session: Session, job_id: int, worker_id: str, error: str, *, retryable: bool = True) -> str:
    job = session.get(Job, job_id, populate_existing=True)
    if job is None or job.lease_owner != worker_id:
        session.rollback()
        return "lost"
    if retryable and job.attempts < job.max_attempts:
        delay = settings.worker.retry_backoff_seconds * (2 ** max(job.attempts - 1, 0))
        job.status, job.run_after = "queued", func.now() + timedelta(seconds=delay)
        outcome = "retry"
    else:
        job.status, job.finished_at = "failed", now()
        outcome = "failed"
    job.last_error, job.lease_owner, job.lease_expires_at = error[:4000], None, None
    session.commit()
    return outcome


def recover_stuck(session: Session) -> int:
    """Running jobs whose lease expired: their worker died. Requeue or fail them."""
    rows = session.execute(text("""
        UPDATE job SET
            status = CASE WHEN attempts < max_attempts THEN 'queued' ELSE 'failed' END,
            finished_at = CASE WHEN attempts < max_attempts THEN NULL ELSE now() END,
            run_after = now(),
            last_error = 'lease expired: worker stopped while running this job (attempt ' || attempts || ')',
            lease_owner = NULL, lease_expires_at = NULL
        WHERE status = 'running' AND lease_expires_at < now()
        RETURNING id, status""")).all()
    session.commit()
    for job_id, status in rows:
        log.warning("recovered stuck job", extra={"job_id": job_id, "new_status": status})
    return len(rows)


def retry(session: Session, job_id: int, actor: str) -> Job:
    """Operator retry of a failed job: same job, attempts reset."""
    job = session.get(Job, job_id)
    if job is None or job.status not in ("failed", "cancelled"):
        raise ValueError("only failed or cancelled jobs can be retried")
    job.status, job.attempts, job.run_after, job.finished_at = "queued", 0, func.now(), None
    job.last_error = f"retried by {actor}; previous error: {job.last_error or ''}"[:4000]
    session.commit()
    return job


def cancel(session: Session, job_id: int) -> Job:
    job = session.get(Job, job_id)
    if job is None or job.status != "queued":
        raise ValueError("only queued jobs can be cancelled")
    job.status, job.finished_at = "cancelled", now()
    session.commit()
    return job


def format_error(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}\n" + "".join(traceback.format_exception(exc)[-6:])
