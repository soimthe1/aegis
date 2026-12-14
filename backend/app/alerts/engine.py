"""
Internal alerting. Rules live in alert_rule (Administration); alerts are rows in `alert` (the bell
and Alerts page). Delivery channels are internal only: in_app always, plus syslog / webhook / SMTP
when configured in config.yaml. Nothing assumes internet access.

Every alert has a dedup key, so re-evaluation never repeats an alert for the same fact.
"""
from __future__ import annotations

import json
import logging
import logging.handlers
import smtplib
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

import httpx
from sqlalchemy import select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.db import session_scope
from app.jobs.registry import JobContext, handler
from app.models import Alert, AlertRule

log = logging.getLogger("app.alerts")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _rule(session: Session, kind: str) -> AlertRule | None:
    return session.scalar(select(AlertRule).where(AlertRule.kind == kind, AlertRule.enabled).limit(1))


def _deliver(alert: Alert, rule: AlertRule) -> dict:
    """Best effort delivery to configured internal channels; the in-app row always exists."""
    result: dict = {"in_app": "ok"}
    channels = set(rule.channels or [])
    cfg = settings.alerts
    payload = {"title": alert.title, "severity": alert.severity, "kind": alert.kind, "body": alert.body,
               "entity_type": alert.entity_type, "entity_id": alert.entity_id, "at": alert.created_at.isoformat()}
    if "syslog" in channels and cfg.syslog.enabled:
        try:
            h = logging.handlers.SysLogHandler(address=(cfg.syslog.host, cfg.syslog.port))
            h.emit(logging.LogRecord("pgvm.alert", logging.WARNING, "", 0, json.dumps(payload), None, None))
            h.close()
            result["syslog"] = "ok"
        except OSError as exc:
            result["syslog"] = f"failed: {exc}"
    if "webhook" in channels and cfg.webhook.enabled and cfg.webhook.url:
        try:
            token = settings.secret(cfg.webhook.token_env)
            headers = {"Authorization": f"Bearer {token}"} if token else {}
            r = httpx.post(cfg.webhook.url, json=payload, headers=headers, timeout=cfg.webhook.timeout_seconds)
            result["webhook"] = "ok" if r.status_code < 300 else f"failed: HTTP {r.status_code}"
        except httpx.HTTPError as exc:
            result["webhook"] = f"failed: {type(exc).__name__}"
    if "email" in channels and cfg.smtp.enabled and rule.condition.get("recipients"):
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[{alert.severity.upper()}] {alert.title}"
            msg["From"] = cfg.smtp.sender
            msg["To"] = ", ".join(rule.condition["recipients"])
            msg.set_content(alert.body or alert.title)
            with smtplib.SMTP(cfg.smtp.host, cfg.smtp.port, timeout=20) as smtp:
                if cfg.smtp.starttls:
                    smtp.starttls()
                if cfg.smtp.username:
                    smtp.login(cfg.smtp.username, settings.secret(cfg.smtp.password_env))
                smtp.send_message(msg)
            result["email"] = "ok"
        except (OSError, smtplib.SMTPException) as exc:
            result["email"] = f"failed: {type(exc).__name__}"
    return result


def raise_alert(session: Session, kind: str, *, title: str, body: str = "", entity_type: str | None = None,
                entity_id: str | None = None, dedup: str, severity: str | None = None) -> Alert | None:
    rule = _rule(session, kind)
    if rule is None:
        return None
    if session.scalar(select(Alert.id).where(Alert.dedup_key == dedup)):
        return None
    alert = Alert(rule_id=rule.id, kind=kind, severity=severity or rule.severity, title=title[:255], body=body,
                  entity_type=entity_type, entity_id=entity_id, dedup_key=dedup[:255])
    try:
        with session.begin_nested():
            session.add(alert)
            session.flush()
    except IntegrityError:
        return None
    alert.delivery = _deliver(alert, rule)
    rule.last_fired_at = _now()
    log.warning("alert raised", extra={"kind": kind, "title": title, "severity": alert.severity})
    return alert


raise_system_alert = raise_alert


# ---------------------------------------------------------------------------------------------
def evaluate_after_import(import_id: int) -> int:
    """Alerts about what one bundle changed for us."""
    from app.bundles.coverage import intelligence_completeness
    raised = 0
    with session_scope() as s:
        new_crit = s.execute(text("""
            SELECT count(DISTINCT x.id), string_agg(DISTINCT v.cve_id, ', ') FILTER (WHERE x.id IS NOT NULL)
            FROM exposure_event e JOIN exposure x ON x.id = e.exposure_id JOIN vulnerability v ON v.id = x.vulnerability_id
            WHERE e.cause_type = 'bundle' AND e.cause_ref = :imp AND e.event IN ('detected', 'reopened')
              AND x.status = 'open' AND x.risk_band = 'critical'"""), {"imp": str(import_id)}).one()
        if new_crit[0]:
            raised += bool(raise_alert(s, "new_critical_exposure", title=f"{new_crit[0]} new critical exposure(s)",
                                       body=f"Bundle import #{import_id}: {new_crit[1][:900]}", entity_type="bundle_import",
                                       entity_id=str(import_id), dedup=f"new_critical:{import_id}"))
        kev = s.execute(text("""
            SELECT v.cve_id, count(x.id) FROM vulnerability_change c JOIN vulnerability v ON v.id = c.vulnerability_id
            JOIN exposure x ON x.vulnerability_id = v.id AND x.status = 'open'
            WHERE c.import_id = :imp AND (c.kind = 'kev_added' OR (c.kind = 'new' AND v.kev)) GROUP BY v.cve_id"""),
                        {"imp": import_id}).all()
        for cve, n in kev:
            raised += bool(raise_alert(s, "new_kev_exposure", title=f"{cve} is now known exploited (CISA KEV)",
                                       body=f"{n} exposure(s) in this environment.", entity_type="vulnerability",
                                       entity_id=cve, dedup=f"kev:{cve}"))
        threshold = float((_rule(s, "epss_threshold") or AlertRule(condition={"epss": 0.7})).condition.get("epss", 0.7))
        crossed = s.execute(text("""
            SELECT c.detail->>'cve_id' FROM vulnerability_change c
            WHERE c.import_id = :imp AND c.kind = 'epss' AND (c.detail->>'after')::float >= :t
              AND COALESCE((c.detail->>'before')::float, 0) < :t"""), {"imp": import_id, "t": threshold}).scalars().all()
        for cve in crossed:
            raised += bool(raise_alert(s, "epss_threshold", title=f"{cve} EPSS crossed {threshold}",
                                       entity_type="vulnerability", entity_id=cve, dedup=f"epss:{cve}:{threshold}"))
        changed = s.scalar(text("""SELECT count(*) FROM exposure_event WHERE cause_type = 'bundle' AND cause_ref = :imp
                                   AND event IN ('applicability_changed', 'resolved')"""), {"imp": str(import_id)})
        if changed:
            raised += bool(raise_alert(s, "applicability_changed", title=f"Applicability changed for {changed} exposure(s)",
                                       body=f"Bundle import #{import_id} revised affected versions.",
                                       entity_type="bundle_import", entity_id=str(import_id),
                                       dedup=f"applicability:{import_id}"))
        state = intelligence_completeness(s)
        for p in state["providers"]:
            for gap in p["gaps"]:
                raised += bool(raise_alert(s, "coverage_gap", title=f"Intelligence coverage gap ({p['provider']})",
                                           body=f"No bundle covers {gap['from']} .. {gap['to']} (after sequence "
                                           f"{gap['after_sequence']}, before {gap['before_sequence']}). Request a recovery "
                                           "delta from the feed operators.", entity_type="coverage",
                                           entity_id=p["provider"], dedup=f"gap:{p['provider']}:{gap['from']}:{gap['to']}"))
    return raised


def evaluate_periodic() -> int:
    from app.freshness import freshness
    raised = 0
    today = _now().date()
    with session_scope() as s:
        f = freshness(s)
        if f["intelligence"]["stale"]:
            raised += bool(raise_alert(s, "intelligence_stale", title="Vulnerability intelligence is stale",
                                       body=f"Newest bundle is {f['intelligence']['age_hours']} h old "
                                       f"(threshold {f['intelligence']['threshold_hours']} h).",
                                       dedup=f"intel_stale:{today}"))
        if f["inventory"]["stale"]:
            raised += bool(raise_alert(s, "inventory_stale", title="Software catalogue is stale",
                                       body=f"Last successful catalogue import {f['inventory']['age_hours']} h ago "
                                       f"(threshold {f['inventory']['threshold_hours']} h).", dedup=f"inv_stale:{today}"))
        days = int((_rule(s, "exception_expiring") or AlertRule(condition={"days": 14})).condition.get("days", 14))
        for ex_id, cve, expires in s.execute(text("""
                SELECT e.id, v.cve_id, e.expires_at FROM risk_exception e JOIN exposure x ON x.id = e.exposure_id
                JOIN vulnerability v ON v.id = x.vulnerability_id
                WHERE e.status = 'approved' AND e.expires_at <= :d"""), {"d": today + timedelta(days=days)}).all():
            raised += bool(raise_alert(s, "exception_expiring", title=f"Exception #{ex_id} ({cve}) expires {expires}",
                                       entity_type="exception", entity_id=str(ex_id), dedup=f"exc_exp:{ex_id}:{expires}"))
        for task_id, title, due in s.execute(text("""
                SELECT id, title, due_date FROM remediation_task
                WHERE due_date < :d AND status NOT IN ('completed', 'cancelled')"""), {"d": today}).all():
            raised += bool(raise_alert(s, "remediation_overdue", title=f"Remediation overdue: {title}",
                                       body=f"Due {due}.", entity_type="remediation_task", entity_id=str(task_id),
                                       dedup=f"overdue:{task_id}:{due}"))
        for x_id, cve, product in s.execute(text("""
                SELECT x.id, v.cve_id, p.product FROM exposure_event e JOIN exposure x ON x.id = e.exposure_id
                JOIN vulnerability v ON v.id = x.vulnerability_id JOIN software_version sv ON sv.id = x.software_version_id
                JOIN software_product p ON p.id = sv.product_id
                WHERE e.cause_type = 'swip' AND e.event = 'detected' AND e.at > now() - interval '1 day'
                  AND x.status = 'open' AND x.risk_band = 'critical'""")).all():
            raised += bool(raise_alert(s, "critical_software_discovered",
                                       title=f"Newly discovered software is critically exposed: {product}",
                                       body=f"{cve}", entity_type="exposure", entity_id=str(x_id), dedup=f"crit_sw:{x_id}"))
    return raised


@handler("alerts_evaluate")
def run_alerts(ctx: JobContext, payload: dict) -> dict:
    return {"raised": evaluate_periodic()}
