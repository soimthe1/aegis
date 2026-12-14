"""Schedule slots and the scheduler tick (run by exactly one worker, via a pg advisory lock)."""
from __future__ import annotations

import logging
from datetime import datetime, timedelta, timezone

from sqlalchemy import func, select

from . import providers
from .bundles import current_baseline, readiness
from .config import Schedule, Settings
from .db import Database
from .jobs import JobQueue
from .models import ProviderState, SyncRun

log = logging.getLogger(__name__)
SCHEDULER_LOCK = "scheduler"


def slot_start(schedule: Schedule, now: datetime) -> datetime:
    """Start of the slot containing `now`. Slots start at 1970-01-01T00:00Z + offset + k * every,
    so every_minutes=1440, offset_minutes=360 means daily at 06:00 UTC."""
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc) + timedelta(minutes=schedule.offset_minutes)
    step = timedelta(minutes=schedule.every_minutes)
    return epoch + ((now - epoch) // step) * step


def next_run(schedule: Schedule, now: datetime) -> datetime | None:
    if not schedule.enabled:
        return None
    return slot_start(schedule, now) + timedelta(minutes=schedule.every_minutes)


def schedules(settings: Settings) -> list[tuple[str, Schedule, str, dict]]:
    """(name, schedule, job kind, payload) for everything the scheduler may enqueue."""
    out = []
    for name in providers.enabled(settings):
        conf = getattr(settings.cfg.providers, name)
        out.append((f"sync:{name}", conf.schedule, "sync", {"provider": name, "mode": "auto"}))
        if hasattr(conf, "reconcile"):
            out.append((f"reconcile:{name}", conf.reconcile, "sync", {"provider": name, "mode": "reconcile"}))
    out.append(("bundle:delta", settings.cfg.bundles.delta_schedule, "bundle", {"type": "delta"}))
    return out


def _reconcile_due(db: Database, name: str, slot: datetime) -> bool:
    """Reconcile only after a complete baseline, and not in the slot in which the baseline (or the
    previous reconciliation) already compared everything."""
    with db.session() as s:
        state = s.get(ProviderState, name)
        if state is None or not state.baseline_complete:
            return False
        baseline_done = s.execute(select(func.max(SyncRun.finished_at)).where(
            SyncRun.provider == name, SyncRun.mode == "baseline", SyncRun.status == "succeeded")).scalar()
    reference = max([t for t in (state.last_reconcile_at, baseline_done) if t is not None], default=None)
    return reference is None or reference < slot


def tick(db: Database, queue: JobQueue, now: datetime | None = None) -> list[int]:
    """Enqueue the current slot of every enabled schedule. The idempotency key includes the slot,
    so repeated ticks (or several workers) never enqueue the same slot twice."""
    now = now or datetime.now(timezone.utc)
    created = []
    with db.session() as s:
        has_baseline = current_baseline(s, db.settings.cfg.producer.id) is not None
    if not has_baseline and db.settings.cfg.bundles.auto_baseline:
        checks = readiness(db)
        if all(ok for name, (ok, _) in checks.items() if name != "baseline dispatched"):
            # every feed synced (NVD: whole corpus): build the first baseline without an operator.
            # Keyed per hour, so a failed build is retried next hour rather than never.
            job_id, new = queue.enqueue("bundle", {"type": "baseline", "reason": "automatic first baseline"},
                                        f"auto:baseline:{now:%Y-%m-%dT%H}", priority=40, requested_by="scheduler")
            if new:
                created.append(job_id)
                log.info("automatic first baseline enqueued", extra={"job_id": job_id})
    for name, sched, kind, payload in schedules(db.settings):
        if not sched.enabled:
            continue
        if name == "bundle:delta" and not has_baseline:
            continue  # deltas need a dispatched baseline (built automatically above when auto_baseline)
        slot = slot_start(sched, now)
        if name.startswith("reconcile:") and not _reconcile_due(db, payload["provider"], slot):
            continue
        job_id, new = queue.enqueue(kind, payload, f"sched:{name}:{slot:%Y-%m-%dT%H:%MZ}",
                                    priority=50 if kind == "sync" else 60, requested_by="scheduler")
        if new:
            created.append(job_id)
            log.info("scheduled job enqueued", extra={"schedule": name, "job_id": job_id, "slot": slot.isoformat()})
    return created
