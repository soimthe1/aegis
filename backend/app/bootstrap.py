"""
Startup work shared by the API and the worker: legacy-database guard and built-in reference data.

Legacy guard: databases created by the former demo mode recorded `{"mode": "demo"}` in
system_state 'installation'. Such a database holds synthetic inventory and demo-signed data, so the
application refuses to start on it until it is replaced by a new empty database.
"""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db import session_scope
from app.models import AlertRule, ApplicationSetting, SystemState
from app.risk.engine import active_model
from app.software.identity import sync_builtin

log = logging.getLogger("app.bootstrap")


class DemoDatabase(RuntimeError):
    pass


DEFAULT_SETTINGS = {
    "retention": {
        "vulnerability_records": "forever",          # the knowledge base is never aged out
        "revision_raw_days": 0,                      # 0 = keep raw JSON of every revision
        "audit_days": 730,
        "bundle_archive_days": 180,
        "import_logs_days": 365,
        "asset_history_days": 365,
        "alerts_days": 180,
        "reports_days": 90,
    },
    "sla_days": {"critical": 15, "high": 30, "medium": 90, "low": 180},
}

DEFAULT_ALERT_RULES = [
    ("New critical exposure", "new_critical_exposure", {"band": "critical"}, "critical"),
    ("New KEV affecting internal software", "new_kev_exposure", {}, "critical"),
    ("High EPSS threshold crossed", "epss_threshold", {"epss": 0.7}, "high"),
    ("Critical software newly discovered", "critical_software_discovered", {"band": "critical"}, "high"),
    ("Vulnerability applicability changed", "applicability_changed", {}, "medium"),
    ("Bundle import failed", "bundle_import_failed", {}, "high"),
    ("Vulnerability feed stale", "intelligence_stale", {}, "high"),
    ("Intelligence coverage gap", "coverage_gap", {}, "high"),
    ("Software catalogue stale", "inventory_stale", {}, "high"),
    ("Exception expiring", "exception_expiring", {"days": 14}, "medium"),
    ("Remediation overdue", "remediation_overdue", {}, "medium"),
]


def check_installation(session: Session) -> None:
    row = session.get(SystemState, "installation")
    if row is None:
        session.add(SystemState(key="installation", value={"initialised_at": datetime.now(timezone.utc).isoformat()}))
        return
    if row.value.get("mode") == "demo":
        raise DemoDatabase(
            "this database was initialised by the former demo mode (synthetic inventory, demo-signed data) and "
            "cannot be used. Point database.name at a new empty database and run migrations.")


def ensure_builtin(session: Session) -> None:
    sync_builtin(session)
    active_model(session)
    for key, value in DEFAULT_SETTINGS.items():
        if session.get(ApplicationSetting, key) is None:
            session.add(ApplicationSetting(key=key, value=value))
    if not session.scalar(select(AlertRule.id).limit(1)):
        for name, kind, condition, severity in DEFAULT_ALERT_RULES:
            session.add(AlertRule(name=name, kind=kind, condition=condition, severity=severity, channels=["in_app"]))


BOOTSTRAP_LOCK = 0x70676D76_0001          # advisory lock id; any constant unique to this app


def bootstrap() -> None:
    with session_scope() as s:
        # The API and the worker start together; on an empty database both would insert the installation row
        # and the built-in rows. One transaction-scoped lock makes the second wait and then find them.
        s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": BOOTSTRAP_LOCK})
        check_installation(s)
        ensure_builtin(s)
    log.info("bootstrap complete")
