"""PostgreSQL job queue: SKIP LOCKED claims, leases with heartbeats, retries with backoff,
stuck-job recovery and idempotency keys."""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime

from sqlalchemy import Engine, text

from .config import Jobs as JobsConfig


class RetryLater(Exception):
    """Raised by a handler that could not start (resource busy). Requeued without using an attempt."""

    def __init__(self, message: str, delay_seconds: int = 60) -> None:
        super().__init__(message)
        self.delay_seconds = delay_seconds


@dataclass
class ClaimedJob:
    id: int
    kind: str
    payload: dict
    attempts: int
    max_attempts: int


class JobQueue:
    def __init__(self, engine: Engine, conf: JobsConfig) -> None:
        self.engine = engine
        self.conf = conf

    def enqueue(self, kind: str, payload: dict, idempotency_key: str, *, priority: int = 100,
                max_attempts: int | None = None, requested_by: str | None = None) -> tuple[int, bool]:
        """Insert a job unless one with the same key exists. Returns (job id, created)."""
        with self.engine.begin() as c:
            row = c.execute(text("""
                INSERT INTO jobs (kind, payload, idempotency_key, priority, max_attempts, requested_by,
                                  status, attempts, run_after, created_at)
                VALUES (:kind, CAST(:payload AS jsonb), :key, :prio, :max, :by, 'queued', 0, now(), now())
                ON CONFLICT (idempotency_key) DO NOTHING RETURNING id"""),
                {"kind": kind, "payload": _json(payload), "key": idempotency_key, "prio": priority,
                 "max": max_attempts or self.conf.max_attempts, "by": requested_by}).first()
            if row:
                return row.id, True
            return c.execute(text("SELECT id FROM jobs WHERE idempotency_key = :k"), {"k": idempotency_key}).scalar_one(), False

    def claim(self, worker_id: str) -> ClaimedJob | None:
        with self.engine.begin() as c:
            row = c.execute(text("""
                UPDATE jobs SET status = 'running', attempts = attempts + 1, locked_by = :w,
                       lease_expires_at = now() + make_interval(secs => :lease), heartbeat_at = now(),
                       started_at = now(), finished_at = NULL
                WHERE id = (SELECT id FROM jobs WHERE status = 'queued' AND run_after <= now()
                            ORDER BY priority, run_after, id FOR UPDATE SKIP LOCKED LIMIT 1)
                RETURNING id, kind, payload, attempts, max_attempts"""),
                {"w": worker_id, "lease": self.conf.lease_seconds}).first()
        return ClaimedJob(row.id, row.kind, row.payload, row.attempts, row.max_attempts) if row else None

    def heartbeat(self, job_id: int, worker_id: str) -> bool:
        """Extend the lease. False if the job is no longer ours (lease expired and was recovered)."""
        with self.engine.begin() as c:
            return c.execute(text("""
                UPDATE jobs SET heartbeat_at = now(), lease_expires_at = now() + make_interval(secs => :lease)
                WHERE id = :id AND locked_by = :w AND status = 'running'"""),
                {"id": job_id, "w": worker_id, "lease": self.conf.lease_seconds}).rowcount == 1

    def complete(self, job_id: int, worker_id: str, result: dict | None = None) -> None:
        with self.engine.begin() as c:
            c.execute(text("""
                UPDATE jobs SET status = 'succeeded', finished_at = now(), result = CAST(:r AS jsonb),
                       locked_by = NULL, lease_expires_at = NULL, last_error = NULL
                WHERE id = :id AND locked_by = :w"""), {"id": job_id, "w": worker_id, "r": _json(result or {})})

    def backoff_seconds(self, attempts: int) -> int:
        return min(self.conf.backoff_base_seconds * 2 ** max(attempts - 1, 0), self.conf.backoff_max_seconds)

    def fail(self, job_id: int, worker_id: str, error: str, permanent: bool = False) -> str:
        """Requeue with exponential backoff, or fail after max_attempts (or at once when permanent:
        retrying cannot help, e.g. no baseline yet). Returns the new status."""
        with self.engine.begin() as c:
            row = c.execute(text("SELECT attempts, max_attempts FROM jobs WHERE id = :id AND locked_by = :w FOR UPDATE"),
                            {"id": job_id, "w": worker_id}).first()
            if row is None:
                return "lost"
            final = permanent or row.attempts >= row.max_attempts
            c.execute(text("""
                UPDATE jobs SET status = :st, last_error = :err, locked_by = NULL, lease_expires_at = NULL,
                       finished_at = CASE WHEN :final THEN now() ELSE NULL END,
                       run_after = now() + make_interval(secs => :delay)
                WHERE id = :id"""),
                {"st": "failed" if final else "queued", "err": error[:4000], "final": final, "id": job_id,
                 "delay": 0 if final else self.backoff_seconds(row.attempts)})
            return "failed" if final else "queued"

    def defer(self, job_id: int, worker_id: str, delay_seconds: int, reason: str) -> None:
        """Requeue without consuming an attempt (the handler never really ran)."""
        with self.engine.begin() as c:
            c.execute(text("""
                UPDATE jobs SET status = 'queued', attempts = GREATEST(attempts - 1, 0), last_error = :why,
                       locked_by = NULL, lease_expires_at = NULL,
                       run_after = now() + make_interval(secs => :d)
                WHERE id = :id AND locked_by = :w"""), {"id": job_id, "w": worker_id, "d": delay_seconds, "why": reason})

    def recover_stuck(self) -> int:
        """Jobs whose lease expired (worker died or hung): requeue, or fail after max_attempts."""
        with self.engine.begin() as c:
            return c.execute(text("""
                UPDATE jobs SET status = CASE WHEN attempts >= max_attempts THEN 'failed' ELSE 'queued' END,
                       finished_at = CASE WHEN attempts >= max_attempts THEN now() ELSE NULL END,
                       last_error = 'lease expired (worker stopped or hung) after attempt ' || attempts,
                       locked_by = NULL, lease_expires_at = NULL, run_after = now()
                WHERE status = 'running' AND lease_expires_at < now()""")).rowcount

    def retry(self, job_id: int) -> bool:
        """Operator retry of a failed job: a fresh set of attempts."""
        with self.engine.begin() as c:
            return c.execute(text("""
                UPDATE jobs SET status = 'queued', attempts = 0, run_after = now(), finished_at = NULL
                WHERE id = :id AND status = 'failed'"""), {"id": job_id}).rowcount == 1

    def counts(self) -> dict[str, int]:
        with self.engine.connect() as c:
            rows = c.execute(text("SELECT status, count(*) AS n FROM jobs GROUP BY status")).all()
        out = {"queued": 0, "running": 0, "succeeded": 0, "failed": 0}
        out.update({r.status: r.n for r in rows})
        return out


def _json(obj: object) -> str:
    return json.dumps(obj, default=_default)


def _default(o: object) -> str:
    if isinstance(o, datetime):
        return o.isoformat()
    raise TypeError(f"not JSON serializable: {type(o).__name__}")
