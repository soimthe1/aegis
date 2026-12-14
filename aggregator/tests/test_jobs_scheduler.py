"""Job queue (claim/lease/retry/stuck recovery/idempotency) and the scheduler, against Postgres."""
import threading
from datetime import datetime, timedelta, timezone

from sqlalchemy import text

from aggregator.config import Schedule
from aggregator.jobs import JobQueue
from aggregator.scheduler import next_run, slot_start, tick

UTC = timezone.utc


def q(db):
    return JobQueue(db.engine, db.settings.cfg.jobs)


def job(db, job_id):
    with db.engine.connect() as c:
        return c.execute(text("SELECT * FROM jobs WHERE id = :id"), {"id": job_id}).first()


def test_enqueue_is_idempotent(db):
    queue = q(db)
    a, created_a = queue.enqueue("sync", {"provider": "kev"}, "key-1")
    b, created_b = queue.enqueue("sync", {"provider": "kev"}, "key-1")
    assert created_a and not created_b and a == b
    assert queue.counts()["queued"] == 1


def test_claim_uses_skip_locked_and_priority(db):
    queue = q(db)
    low, _ = queue.enqueue("sync", {}, "low", priority=100)
    high, _ = queue.enqueue("sync", {}, "high", priority=10)
    first = queue.claim("w1")
    assert first.id == high and first.attempts == 1
    # A second worker, while the first claim's row is locked inside another transaction, must skip it.
    with db.engine.begin() as c:
        c.execute(text("SELECT id FROM jobs WHERE id = :id FOR UPDATE"), {"id": low})
        claimed = []
        t = threading.Thread(target=lambda: claimed.append(queue.claim("w2")))
        t.start()
        t.join(10)
        assert claimed == [None]  # did not block, did not take the locked row
    assert queue.claim("w2").id == low
    assert queue.claim("w3") is None


def test_concurrent_claims_never_return_the_same_job(db):
    queue = q(db)
    for i in range(20):
        queue.enqueue("sync", {}, f"k{i}")
    # Make every job due regardless of clock steps (Docker Desktop's VM clock can jump back).
    with db.engine.begin() as c:
        c.execute(text("UPDATE jobs SET run_after = now() - interval '1 hour'"))
    got, lock = [], threading.Lock()

    def worker(name):
        while (j := queue.claim(name)) is not None:
            with lock:
                got.append(j.id)

    threads = [threading.Thread(target=worker, args=(f"w{i}",)) for i in range(4)]
    [t.start() for t in threads]
    [t.join(30) for t in threads]
    assert sorted(got) == list(range(1, 21))


def test_lease_heartbeat_and_complete(db):
    queue = q(db)
    jid, _ = queue.enqueue("sync", {}, "k")
    queue.claim("w1")
    before = job(db, jid).lease_expires_at
    assert queue.heartbeat(jid, "w1")
    assert job(db, jid).lease_expires_at >= before
    assert not queue.heartbeat(jid, "someone-else")
    queue.complete(jid, "w1", {"ok": True})
    row = job(db, jid)
    assert row.status == "succeeded" and row.result == {"ok": True} and row.locked_by is None


def test_retry_with_backoff_then_final_failure(db):
    queue = q(db)
    jid, _ = queue.enqueue("sync", {}, "k", max_attempts=2)
    queue.claim("w1")
    assert queue.fail(jid, "w1", "boom 1") == "queued"
    row = job(db, jid)
    with db.engine.connect() as c:  # compare on the database clock
        delay = c.execute(text("SELECT extract(epoch FROM run_after - now()) FROM jobs WHERE id = :id"), {"id": jid}).scalar()
    assert row.status == "queued" and row.last_error == "boom 1"
    # Exact value is base (30 s); allow for Docker Desktop VM clock steps of a few minutes.
    assert 0 < delay <= db.settings.cfg.jobs.backoff_base_seconds + 300
    assert queue.claim("w1") is None  # not before run_after
    with db.engine.begin() as c:
        c.execute(text("UPDATE jobs SET run_after = now() WHERE id = :id"), {"id": jid})
    assert queue.claim("w1").attempts == 2
    assert queue.fail(jid, "w1", "boom 2") == "failed"
    assert job(db, jid).status == "failed"
    assert queue.retry(jid) and job(db, jid).status == "queued" and job(db, jid).attempts == 0


def test_backoff_grows_exponentially_and_is_capped(db):
    queue = q(db)
    base, cap = db.settings.cfg.jobs.backoff_base_seconds, db.settings.cfg.jobs.backoff_max_seconds
    assert [queue.backoff_seconds(n) for n in (1, 2, 3)] == [base, base * 2, base * 4]
    assert queue.backoff_seconds(50) == cap


def test_permanent_failure_and_defer(db):
    queue = q(db)
    jid, _ = queue.enqueue("bundle", {}, "k", max_attempts=5)
    queue.claim("w1")
    queue.defer(jid, "w1", 0, "busy")
    row = job(db, jid)
    assert row.status == "queued" and row.attempts == 0  # deferral does not use an attempt
    queue.claim("w1")
    assert queue.fail(jid, "w1", "no baseline", permanent=True) == "failed"


def test_stuck_job_recovery(db):
    queue = q(db)
    a, _ = queue.enqueue("sync", {}, "a", max_attempts=3)
    b, _ = queue.enqueue("sync", {}, "b", max_attempts=1)
    queue.claim("dead-worker")
    queue.claim("dead-worker")
    assert queue.recover_stuck() == 0  # leases still valid
    with db.engine.begin() as c:
        c.execute(text("UPDATE jobs SET lease_expires_at = now() - interval '1 second'"))
    assert queue.recover_stuck() == 2
    assert job(db, a).status == "queued" and "lease expired" in job(db, a).last_error
    assert job(db, b).status == "failed"  # out of attempts
    assert queue.complete(a, "dead-worker") is None and job(db, a).status == "queued"  # the dead worker lost it


# ---- scheduler ----------------------------------------------------------------------------------
def test_slot_start_and_next_run():
    daily = Schedule(every_minutes=1440, offset_minutes=360)
    now = datetime(2026, 10, 8, 10, 30, tzinfo=UTC)
    assert slot_start(daily, now) == datetime(2026, 10, 8, 6, 0, tzinfo=UTC)
    assert slot_start(daily, datetime(2026, 10, 8, 5, 59, tzinfo=UTC)) == datetime(2026, 10, 7, 6, 0, tzinfo=UTC)
    assert next_run(daily, now) == datetime(2026, 10, 9, 6, 0, tzinfo=UTC)
    two_hours = Schedule(every_minutes=120)
    assert slot_start(two_hours, now) == datetime(2026, 10, 8, 10, 0, tzinfo=UTC)
    assert next_run(Schedule(enabled=False), now) is None


def test_tick_enqueues_each_slot_once_and_waits_for_baseline(db):
    queue = q(db)
    now = datetime(2026, 10, 8, 10, 30, tzinfo=UTC)
    created = tick(db, queue, now)
    with db.engine.connect() as c:
        keys = [r.idempotency_key for r in c.execute(text("SELECT idempotency_key FROM jobs ORDER BY id"))]
    assert keys == ["sched:sync:nvd:2026-10-08T10:00Z", "sched:sync:kev:2026-10-08T08:15Z", "sched:sync:epss:2026-10-08T00:30Z"]
    assert len(created) == 3  # no delta (no baseline) and no reconcile (no complete corpus yet)
    assert tick(db, queue, now + timedelta(minutes=5)) == []  # same slots
    assert len(tick(db, queue, now + timedelta(minutes=100))) == 1  # 12:10: next nvd slot only


def test_first_baseline_is_enqueued_automatically_once_feeds_are_synced(db, seven_zip):
    from tests.test_bundles import sync_all
    queue = q(db)
    now = datetime(2026, 10, 8, 10, 30, tzinfo=UTC)

    def keys():
        with db.engine.connect() as c:
            return [r.idempotency_key for r in c.execute(text("SELECT idempotency_key FROM jobs"))]
    tick(db, queue, now)
    assert not any(k.startswith("auto:baseline") for k in keys())      # feeds not synced yet
    sync_all(db)
    tick(db, queue, now)
    assert "auto:baseline:2026-10-08T10" in keys()
    tick(db, queue, now + timedelta(minutes=10))                        # same hour: not twice
    assert sum(k.startswith("auto:baseline") for k in keys()) == 1
