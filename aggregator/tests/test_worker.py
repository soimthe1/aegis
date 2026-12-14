"""Worker: executes queued jobs through the real handlers and records the outcome."""
from sqlalchemy import text

from aggregator.db import advisory_lock
from aggregator.jobs import JobQueue
from aggregator.sync import provider_lock
from aggregator.worker import Worker


def status(db, job_id):
    with db.engine.connect() as c:
        return c.execute(text("SELECT status, attempts, last_error, result FROM jobs WHERE id = :i"), {"i": job_id}).first()


def test_worker_runs_sync_and_bundle_jobs(db, seven_zip):
    queue = JobQueue(db.engine, db.settings.cfg.jobs)
    w = Worker(db)
    ids = [queue.enqueue("sync", {"provider": p, "mode": "auto"}, f"t:{p}")[0] for p in ("nvd", "kev", "epss")]
    delta, _ = queue.enqueue("bundle", {"type": "delta"}, "t:delta", priority=200)
    while w.run_once():
        pass
    assert all(status(db, i).status == "succeeded" for i in ids)
    assert status(db, ids[0]).result["new"] == 21
    st = status(db, delta)  # no baseline yet: permanent failure, no pointless retries
    assert st.status == "failed" and st.attempts == 1 and "no baseline" in st.last_error

    base, _ = queue.enqueue("bundle", {"type": "baseline"}, "t:baseline")
    assert w.run_once() and status(db, base).status == "succeeded"
    assert status(db, base).result["sequence"] == 1


def test_busy_provider_defers_without_using_an_attempt(db):
    queue = JobQueue(db.engine, db.settings.cfg.jobs)
    jid, _ = queue.enqueue("sync", {"provider": "kev"}, "t:busy")
    with advisory_lock(db.engine, provider_lock("kev")) as got:
        assert got
        assert Worker(db).run_once()
    st = status(db, jid)
    assert st.status == "queued" and st.attempts == 0 and "another sync" in st.last_error
