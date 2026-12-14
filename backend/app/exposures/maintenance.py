"""Periodic exposure maintenance: exception expiry, ignore-period expiry, daily metric snapshots, retention."""
from __future__ import annotations

import logging
import shutil
from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert

from app import audit
from app.config import settings
from app.db import session_scope
from app.jobs.registry import JobContext, handler
from app.models import ApplicationSetting, ExceptionDecision, ExposureEvent, MetricSnapshot, RiskException

log = logging.getLogger("app.exposures.maintenance")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def expire_exceptions() -> int:
    """Approved exceptions past their expiry return the exposure to attention automatically."""
    today = _now().date()
    n = 0
    with session_scope() as s:
        for ex in s.scalars(select(RiskException).where(RiskException.status == "approved",
                                                        RiskException.expires_at < today)):
            ex.status = "expired"
            s.add(ExceptionDecision(exception_id=ex.id, action="expired", actor="system",
                                    note=f"expired on {ex.expires_at}"))
            s.add(ExposureEvent(exposure_id=ex.exposure_id, event="exception_expired", cause_type="system",
                                cause_ref=str(ex.id), details={"expires_at": ex.expires_at}))
            audit.record(s, actor="system", actor_type="system", action="exception.expired", entity_type="exception",
                         entity_id=ex.id, before={"status": "approved"}, after={"status": "expired"})
            n += 1
        s.flush()
        refresh_exception_state(s)
    if n:
        log.info("exceptions expired", extra={"count": n})
    return n


def refresh_exception_state(s) -> None:
    """exposure.exception_state from the exceptions table (active > requested > expired > none)."""
    s.flush()                     # raw SQL below must see pending ORM changes (text() does not autoflush)
    s.execute(text("""
        UPDATE exposure x SET exception_state = COALESCE(q.state, 'none')
        FROM (SELECT x2.id,
                     (SELECT CASE WHEN bool_or(e.status = 'approved') THEN 'active'
                                  WHEN bool_or(e.status = 'requested') THEN 'requested'
                                  WHEN bool_or(e.status = 'expired') THEN 'expired' END
                        FROM risk_exception e WHERE e.exposure_id = x2.id) AS state
              FROM exposure x2) q
        WHERE x.id = q.id AND x.exception_state IS DISTINCT FROM COALESCE(q.state, 'none')"""))


def refresh_remediation_state(s) -> None:
    s.flush()
    s.execute(text("""
        UPDATE exposure x SET remediation_state = COALESCE(q.state, 'none')
        FROM (SELECT x2.id,
                     (SELECT CASE WHEN bool_or(t.status IN ('in_progress', 'blocked')) THEN 'in_progress'
                                  WHEN bool_or(t.status IN ('not_started', 'planned')) THEN 'planned'
                                  WHEN bool_or(t.status = 'completed') THEN 'completed' END
                        FROM remediation_task t WHERE t.exposure_id = x2.id AND t.status <> 'cancelled') AS state
              FROM exposure x2) q
        WHERE x.id = q.id AND x.remediation_state IS DISTINCT FROM COALESCE(q.state, 'none')"""))


def reactivate_ignored() -> int:
    with session_scope() as s:
        ids = s.scalars(text("""UPDATE software_observation SET resolution_status = 'pending', ignored_until = NULL
                                WHERE resolution_status = 'ignored' AND ignored_until IS NOT NULL
                                  AND ignored_until < now() RETURNING id""")).all()
    return len(ids)


METRIC_SQL = {
    "exposures_open": "SELECT count(*) FROM exposure WHERE status = 'open'",
    "exposures_open_critical": "SELECT count(*) FROM exposure WHERE status = 'open' AND risk_band = 'critical'",
    "exposures_open_high": "SELECT count(*) FROM exposure WHERE status = 'open' AND risk_band = 'high'",
    "exposures_open_medium": "SELECT count(*) FROM exposure WHERE status = 'open' AND risk_band = 'medium'",
    "exposures_open_low": "SELECT count(*) FROM exposure WHERE status = 'open' AND risk_band = 'low'",
    "kev_exposures": """SELECT count(*) FROM exposure x JOIN vulnerability v ON v.id = x.vulnerability_id
                        WHERE x.status = 'open' AND v.kev""",
    "kev_vulnerabilities": """SELECT count(DISTINCT x.vulnerability_id) FROM exposure x JOIN vulnerability v
                              ON v.id = x.vulnerability_id WHERE x.status = 'open' AND v.kev""",
    "kev_affected_assets": """WITH sv AS (SELECT DISTINCT x.software_version_id FROM exposure x
                                          JOIN vulnerability v ON v.id = x.vulnerability_id WHERE x.status = 'open' AND v.kev)
                              SELECT count(DISTINCT i.asset_id) FROM sv
                              JOIN software_observation o ON o.software_version_id = sv.software_version_id
                               AND o.resolution_status IN ('auto','approved')
                              JOIN installation i ON i.observation_id = o.id AND i.present""",
    "high_epss_exposures": """SELECT count(*) FROM exposure x JOIN vulnerability v ON v.id = x.vulnerability_id
                              WHERE x.status = 'open' AND v.epss >= 0.7""",
    "affected_assets": """WITH sv AS (SELECT DISTINCT software_version_id FROM exposure WHERE status = 'open')
                          SELECT count(DISTINCT i.asset_id) FROM sv
                          JOIN software_observation o ON o.software_version_id = sv.software_version_id
                           AND o.resolution_status IN ('auto','approved')
                          JOIN installation i ON i.observation_id = o.id AND i.present
                          JOIN asset a ON a.id = i.asset_id AND a.present""",
    "exposures_detected_today": """SELECT count(*) FROM exposure_event WHERE event IN ('detected','reopened')
                                   AND at >= date_trunc('day', now())""",
    "exposures_resolved_today": """SELECT count(*) FROM exposure_event WHERE event = 'resolved'
                                   AND at >= date_trunc('day', now())""",
    "tasks_open": "SELECT count(*) FROM remediation_task WHERE status NOT IN ('completed','cancelled')",
    "tasks_completed_today": "SELECT count(*) FROM remediation_task WHERE completed_at >= date_trunc('day', now())",
    "exceptions_active": "SELECT count(*) FROM risk_exception WHERE status = 'approved'",
}


def snapshot_metrics(day: date | None = None) -> dict:
    """Upsert today's trend points (idempotent: re-running replaces today's values)."""
    day = day or _now().date()
    values = {}
    with session_scope() as s:
        for metric, sql in METRIC_SQL.items():
            values[metric] = float(s.scalar(text(sql)) or 0)
        stmt = pg_insert(MetricSnapshot).values([{"day": day, "metric": m, "value": v}
                                                 for m, v in values.items()])
        s.execute(stmt.on_conflict_do_update(index_elements=["day", "metric"], set_={"value": stmt.excluded.value}))
    return values


def apply_retention() -> dict:
    with session_scope() as s:
        row = s.get(ApplicationSetting, "retention")
        policy = (row.value if row else {}) or {}
        out = {}
        audit_days = int(policy.get("audit_days") or 0)
        if audit_days:
            out["audit"] = s.execute(text("DELETE FROM audit_event WHERE at < now() - make_interval(days => :d)"),
                                     {"d": audit_days}).rowcount
        alert_days = int(policy.get("alerts_days") or 0)
        if alert_days:
            out["alerts"] = s.execute(text("DELETE FROM alert WHERE created_at < now() - make_interval(days => :d)"),
                                      {"d": alert_days}).rowcount
        raw_days = int(policy.get("revision_raw_days") or 0)
        if raw_days:     # keep the change summary forever; drop raw JSON of superseded revisions only
            out["revision_raw"] = s.execute(text("""
                UPDATE vulnerability_revision r SET raw = NULL WHERE raw IS NOT NULL
                  AND ingested_at < now() - make_interval(days => :d)
                  AND NOT EXISTS (SELECT 1 FROM vulnerability v WHERE v.current_revision_id = r.id)"""),
                {"d": raw_days}).rowcount
        out["sessions"] = s.execute(text("DELETE FROM user_session WHERE expires_at < now()")).rowcount
        # rows left behind by workers that were killed instead of stopped
        out["worker_heartbeats"] = s.execute(text("DELETE FROM worker_heartbeat WHERE beat_at < now() - interval '24 hours'")).rowcount
        out["jobs"] = s.execute(text("""DELETE FROM job WHERE status IN ('succeeded', 'cancelled')
                                        AND finished_at < now() - interval '30 days'""")).rowcount
        archive_days = int(policy.get("bundle_archive_days") or 0)
    if archive_days:
        cutoff = _now() - timedelta(days=archive_days)
        removed = 0
        for base in (settings.bundles.archive_dir, settings.bundles.quarantine_dir):
            root = settings.path(base)
            if not root.exists():
                continue
            for f in root.rglob("*"):
                if f.is_file() and datetime.fromtimestamp(f.stat().st_mtime, timezone.utc) < cutoff:
                    f.unlink()
                    removed += 1
        out["archived_files"] = removed
    reports = settings.path(settings.reports.output_dir)
    if reports.exists():
        cutoff = _now() - timedelta(days=settings.reports.keep_days)
        for f in reports.rglob("*"):
            if f.is_file() and datetime.fromtimestamp(f.stat().st_mtime, timezone.utc) < cutoff:
                f.unlink()
    work = settings.path(settings.bundles.work_dir)
    if work.exists():                       # abandoned work dirs of finished imports
        for d in work.iterdir():
            if d.is_dir() and datetime.fromtimestamp(d.stat().st_mtime, timezone.utc) < _now() - timedelta(days=7):
                shutil.rmtree(d, ignore_errors=True)
    return out


@handler("maintenance")
def run_maintenance(ctx: JobContext, payload: dict) -> dict:
    task = payload.get("task", "all")
    out: dict = {}
    if task in ("all", "exceptions"):
        out["exceptions_expired"] = expire_exceptions()
        out["ignored_reactivated"] = reactivate_ignored()
        with session_scope() as s:
            refresh_remediation_state(s)
    if task in ("all", "metrics"):
        out["metrics"] = snapshot_metrics()
    if task in ("all", "retention"):
        out["retention"] = apply_retention()
    return out
