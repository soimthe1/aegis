"""The two independent freshness clocks: vulnerability intelligence and asset/software inventory.
Conclusions are only as current as the older of the two."""
from __future__ import annotations

from datetime import datetime, timezone

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.bundles.coverage import intelligence_completeness
from app.config import settings
from app.models import Bundle, SourceState, SwipSyncState


def _age_hours(ts: datetime | None) -> float | None:
    if ts is None:
        return None
    return round((datetime.now(timezone.utc) - ts).total_seconds() / 3600, 1)


def freshness(session: Session) -> dict:
    cfg = settings.freshness
    latest = session.execute(select(Bundle).where(Bundle.status == "imported")
                             .order_by(Bundle.source_created_at.desc()).limit(1)).scalar()
    sources = {s.provider: {"dataset_version": s.dataset_version, "to_state": s.to_state,
                            "bundle_created_at": s.source_created_at, "age_hours": _age_hours(s.source_created_at)}
               for s in session.scalars(select(SourceState))}
    intel_age = _age_hours(latest.source_created_at) if latest else None
    completeness = intelligence_completeness(session)
    swip = session.get(SwipSyncState, 1)
    inv_ts = swip.last_success_at if swip else None
    inv_age = _age_hours(inv_ts)
    imported = session.scalar(select(func.count()).select_from(Bundle).where(Bundle.status == "imported"))
    return {
        "intelligence": {
            "latest_bundle_id": latest.id if latest else None, "latest_sequence": latest.sequence if latest else None,
            "latest_bundle_type": latest.bundle_type if latest else None,
            "bundle_created_at": latest.source_created_at if latest else None,
            "imported_at": latest.imported_at if latest else None, "bundles_imported": imported,
            "age_hours": intel_age, "threshold_hours": cfg.intelligence_stale_hours,
            "stale": intel_age is None or intel_age > cfg.intelligence_stale_hours,
            "completeness": completeness["state"], "coverage": completeness, "sources": sources,
        },
        "inventory": {
            "last_success_at": inv_ts, "inventory_as_of": swip.inventory_as_of if swip else None,
            "last_attempt_at": swip.last_attempt_at if swip else None, "status": swip.status if swip else "never",
            "last_error": swip.last_error if swip else None, "last_error_code": swip.last_error_code if swip else None,
            "consecutive_failures": swip.consecutive_failures if swip else 0,
            "age_hours": inv_age, "threshold_hours": cfg.inventory_stale_hours,
            "stale": inv_age is None or inv_age > cfg.inventory_stale_hours,
            "source": "file" if settings.inventory_files.enabled else "none",
        },
    }
