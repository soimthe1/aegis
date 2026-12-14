"""Durable job queue on PostgreSQL: idempotency, SKIP LOCKED, leases, retries, stuck-job recovery."""
import pytest
from sqlalchemy import text

from app.db import new_session, session_scope
from app.jobs import queue
from app.models import Job

pytestmark = pytest.mark.usefixtures("db")


def _job(job_id):
    with session_scope() as s:
        return s.get(Job, job_id)


def test_enqueue_is_idempotent_while_active():
    with session_scope() as s:
        a = queue.enqueue(s, "rematch", {"x": 1}, idempotency_key="k1")
        b = queue.enqueue(s, "rematch", {"x": 2}, idempotency_key="k1")
        assert a.id == b.id
    s1 = new_session()
    try:
        job = queue.claim(s1, "w1")
        queue.complete(s1, job.id, "w1", {"ok": True})
    finally:
        s1.close()
    with session_scope() as s:                       # finished jobs no longer block the key
        c = queue.enqueue(s, "rematch", {}, idempotency_key="k1")
        assert c.id != a.id


def test_concurrent_claims_never_share_a_job():
    with session_scope() as s:
        ids = {queue.enqueue(s, "rematch", {"n": i}).id for i in range(5)}
    sessions = [new_session() for _ in range(6)]
    try:
        claimed = [queue.claim(sx, f"w{i}") for i, sx in enumerate(sessions)]
    finally:
        for sx in sessions:
            sx.close()
    got = [j.id for j in claimed if j]
    assert sorted(got) == sorted(ids) and claimed.count(None) == 1     # 5 jobs, 6 workers, no duplicates


def test_priority_and_run_after_order():
    from datetime import timedelta
    with session_scope() as s:
        later = queue.enqueue(s, "rematch", {}, priority=1, run_after=queue.now() + timedelta(hours=1)).id
        low = queue.enqueue(s, "rematch", {}, priority=200).id
        high = queue.enqueue(s, "rematch", {}, priority=5).id
    s1 = new_session()
    try:
        assert queue.claim(s1, "w").id == high
        assert queue.claim(s1, "w").id == low
        assert queue.claim(s1, "w") is None                            # not due yet
    finally:
        s1.close()
    assert _job(later).status == "queued"


def test_heartbeat_and_lost_lease():
    with session_scope() as s:
        jid = queue.enqueue(s, "rematch", {}).id
    s1 = new_session()
    try:
        queue.claim(s1, "w1")
        assert queue.heartbeat(s1, jid, "w1") is True
        assert queue.heartbeat(s1, jid, "someone-else") is False
    finally:
        s1.close()


def test_failure_retries_with_backoff_then_fails():
    with session_scope() as s:
        jid = queue.enqueue(s, "rematch", {}, max_attempts=2).id
    s1 = new_session()
    try:
        queue.claim(s1, "w")
        assert queue.fail(s1, jid, "w", "boom") == "retry"
        j = _job(jid)
        assert j.status == "queued" and j.last_error == "boom"
        with session_scope() as s:                    # backoff measured on the database clock
            assert s.scalar(text("SELECT run_after > now() FROM job WHERE id = :i"), {"i": jid})
        with session_scope() as s:
            s.execute(text("UPDATE job SET run_after = now() - interval '1 second' WHERE id = :i"), {"i": jid})
        again = queue.claim(s1, "w")
        assert again is not None and again.id == jid
        assert queue.fail(s1, jid, "w", "boom again") == "failed"
        assert _job(jid).status == "failed"
    finally:
        s1.close()


def test_permanent_failure_does_not_retry():
    with session_scope() as s:
        jid = queue.enqueue(s, "rematch", {}).id
    s1 = new_session()
    try:
        queue.claim(s1, "w")
        assert queue.fail(s1, jid, "w", "bad input", retryable=False) == "failed"
    finally:
        s1.close()


def test_stuck_job_recovered_after_lease_expiry():
    with session_scope() as s:
        jid = queue.enqueue(s, "rematch", {}, max_attempts=3).id
    s1 = new_session()
    try:
        queue.claim(s1, "crashed-worker")
    finally:
        s1.close()
    with session_scope() as s:                                        # worker died: lease runs out
        s.execute(text("UPDATE job SET lease_expires_at = now() - interval '1 minute' WHERE id = :i"), {"i": jid})
        assert queue.recover_stuck(s) == 1
    j = _job(jid)
    assert j.status == "queued" and j.lease_owner is None and "lease expired" in j.last_error
    s2 = new_session()
    try:
        assert queue.claim(s2, "w2").id == jid                        # picked up again
        assert queue.fail(s2, jid, "crashed-worker", "late") == "lost"  # the dead worker cannot touch it
    finally:
        s2.close()


def test_stuck_job_fails_after_max_attempts():
    with session_scope() as s:
        jid = queue.enqueue(s, "rematch", {}, max_attempts=1).id
    s1 = new_session()
    try:
        queue.claim(s1, "w")
    finally:
        s1.close()
    with session_scope() as s:
        s.execute(text("UPDATE job SET lease_expires_at = now() - interval '1 minute' WHERE id = :i"), {"i": jid})
        queue.recover_stuck(s)
    assert _job(jid).status == "failed"


def test_operator_retry_and_cancel():
    with session_scope() as s:
        a = queue.enqueue(s, "rematch", {}).id
        b = queue.enqueue(s, "rematch", {}).id
    s1 = new_session()
    try:
        job = queue.claim(s1, "w")
        queue.fail(s1, job.id, "w", "x", retryable=False)
        with pytest.raises(ValueError):
            queue.cancel(s1, job.id)                                 # only queued jobs can be cancelled
        queue.retry(s1, job.id, "admin")
        assert _job(job.id).status == "queued" and _job(job.id).attempts == 0
        other = b if job.id == a else a
        queue.cancel(s1, other)
        assert _job(other).status == "cancelled"
    finally:
        s1.close()


def test_claim_by_id_never_takes_a_job_a_worker_already_holds():
    """CLI `import-bundle --now` claims its own job by id; it must lose cleanly to a worker that got there first."""
    with session_scope() as s:
        jid = queue.enqueue(s, "rematch", {}).id
        other = queue.enqueue(s, "rematch", {}, priority=1).id
    s1 = new_session()
    try:
        assert queue.claim(s1, "worker", job_id=jid).id == jid      # exactly that job, not the higher-priority one
        assert queue.claim(s1, "cli", job_id=jid) is None           # already running elsewhere
        assert _job(other).status == "queued"
    finally:
        s1.close()
