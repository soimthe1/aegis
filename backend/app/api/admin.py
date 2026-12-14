"""Administration & Settings."""
from __future__ import annotations

from datetime import datetime, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app import audit
from app.api.common import Page, csv_response, paginate
from app.auth.core import Principal, hash_password, new_service_token, require
from app.auth.rbac import PERMISSIONS, ROLES, matrix
from app.config import settings
from app.db import get_session
from app.jobs import queue
from app.models import (Alert, AlertRule, ApplicationSetting, AuditEvent, EntityTag, Exposure, Job, ReconciliationRun,
                        RiskModel, ServiceAccount, SoftwareMappingRule, SwipSyncRun, Tag, UserAccount, Vulnerability)
from app.risk.engine import DEFAULT_THRESHOLDS, DEFAULT_WEIGHTS, active_model, compute, exposure_inputs, validate_model
from app.inventory.sync import state as inventory_state

router = APIRouter(prefix="/api/admin", tags=["admin"])


def _now() -> datetime:
    return datetime.now(timezone.utc)


# ------------------------------------------------------------------ software catalogue (inventory)
@router.get("/inventory")
def inventory(_: Principal = Depends(require("admin.view")), s: Session = Depends(get_session)):
    c = settings.inventory_files
    st = inventory_state(s)
    runs = s.scalars(select(SwipSyncRun).order_by(SwipSyncRun.id.desc()).limit(15)).all()
    return {"config": {"enabled": c.enabled, "intake_dir": str(settings.path(c.intake_dir)),
                       "scan_seconds": c.scan_seconds, "upload_max_mb": c.upload_max_mb},
            "state": {"status": st.status, "last_success_at": st.last_success_at, "last_attempt_at": st.last_attempt_at,
                      "last_error": st.last_error, "last_error_code": st.last_error_code,
                      "consecutive_failures": st.consecutive_failures},
            "runs": [{"id": r.id, "status": r.status, "started_at": r.started_at, "finished_at": r.finished_at,
                      "error": r.error, "stats": {k: v for k, v in (r.stats or {}).items() if k != "matching"}}
                     for r in runs]}


# ------------------------------------------------------------------ roles & users
@router.get("/roles")
def roles(_: Principal = Depends(require("admin.view"))):
    return {"roles": matrix(), "permissions": [{"key": k, "description": v} for k, v in PERMISSIONS.items()]}


class UserIn(BaseModel):
    username: str | None = None
    display_name: str | None = None
    email: str | None = None
    title: str | None = None
    role: str | None = None
    active: bool | None = None
    password: str | None = None


def _user(u: UserAccount) -> dict:
    return {"id": u.id, "username": u.username, "display_name": u.display_name, "email": u.email, "title": u.title,
            "role": u.role, "role_label": ROLES.get(u.role, {}).get("label", u.role), "auth_source": u.auth_source,
            "active": u.active, "last_login_at": u.last_login_at, "created_at": u.created_at}


@router.get("/users")
def users(_: Principal = Depends(require("users.manage")), s: Session = Depends(get_session)):
    return [_user(u) for u in s.scalars(select(UserAccount).order_by(UserAccount.username))]


@router.post("/users")
def create_user(body: UserIn, p: Principal = Depends(require("users.manage")), s: Session = Depends(get_session)):
    if not body.username or body.role not in ROLES:
        raise HTTPException(400, f"username and a role ({', '.join(ROLES)}) are required")
    if s.scalar(select(UserAccount).where(UserAccount.username == body.username.lower())):
        raise HTTPException(400, "user already exists")
    # pre-provisioned directory account: it signs in with its AD password (the role is re-applied from
    # auth.ldap.user_roles / group_roles at every sign-in). Break-glass passwords: `python -m app.cli create-admin`.
    u = UserAccount(username=body.username.lower(), display_name=body.display_name or body.username, email=body.email,
                    title=body.title, role=body.role, auth_source="ldap")
    s.add(u)
    s.flush()
    audit.record(s, actor=p.username, action="user.created", entity_type="user", entity_id=u.username,
                 after={"role": u.role})
    s.commit()
    return _user(u)


@router.patch("/users/{user_id}")
def update_user(user_id: int, body: UserIn, p: Principal = Depends(require("users.manage")),
                s: Session = Depends(get_session)):
    u = s.get(UserAccount, user_id)
    if u is None:
        raise HTTPException(404, "user not found")
    before = _user(u)
    if body.role is not None:
        if body.role not in ROLES:
            raise HTTPException(400, "unknown role")
        if u.username == p.username and body.role != "administrator":
            raise HTTPException(400, "you cannot remove your own administrator role")
        u.role = body.role
    if body.active is not None:
        if u.username == p.username and not body.active:
            raise HTTPException(400, "you cannot deactivate yourself")
        u.active = body.active
    for f in ("display_name", "email", "title"):
        if getattr(body, f) is not None:
            setattr(u, f, getattr(body, f))
    if body.password:
        if u.auth_source != "local":
            raise HTTPException(400, "only break-glass accounts (create-admin) have a password here; directory accounts use their AD password")
        try:
            u.password_hash = hash_password(body.password)
        except ValueError as exc:
            raise HTTPException(400, str(exc)) from exc
    audit.record(s, actor=p.username, action="user.updated", entity_type="user", entity_id=u.username, before=before,
                 after=_user(u) | {"password_changed": bool(body.password)})
    s.commit()
    return _user(u)


# ------------------------------------------------------------------ service accounts
class ServiceIn(BaseModel):
    name: str | None = None
    description: str | None = None
    permissions: list[str] | None = None
    status: str | None = None
    expires_at: datetime | None = None


def _svc(a: ServiceAccount) -> dict:
    return {"id": a.id, "name": a.name, "description": a.description, "permissions": a.permissions,
            "status": a.status, "token_prefix": a.token_prefix, "type": "Bearer token", "created_by": a.created_by,
            "created_at": a.created_at, "last_used_at": a.last_used_at, "expires_at": a.expires_at}


@router.get("/service-accounts")
def service_accounts(_: Principal = Depends(require("users.manage")), s: Session = Depends(get_session)):
    return {"inbound": [_svc(a) for a in s.scalars(select(ServiceAccount).order_by(ServiceAccount.name))],
            "outbound": []}


@router.post("/service-accounts")
def create_service_account(body: ServiceIn, p: Principal = Depends(require("users.manage")),
                           s: Session = Depends(get_session)):
    if not body.name or not body.permissions:
        raise HTTPException(400, "name and at least one permission are required")
    bad = set(body.permissions) - set(PERMISSIONS)
    if bad or "users.manage" in body.permissions:
        raise HTTPException(400, f"invalid permissions: {sorted(bad) or ['users.manage is not allowed for services']}")
    token, digest, prefix = new_service_token()
    a = ServiceAccount(name=body.name, description=body.description, permissions=body.permissions, token_hash=digest,
                       token_prefix=prefix, created_by=p.username, expires_at=body.expires_at)
    s.add(a)
    s.flush()
    audit.record(s, actor=p.username, action="service_account.created", entity_type="service_account",
                 entity_id=a.name, after={"permissions": body.permissions})
    s.commit()
    return {**_svc(a), "token": token, "token_note": "Shown once. Store it in the client's secret store."}


@router.patch("/service-accounts/{account_id}")
def update_service_account(account_id: int, body: ServiceIn, p: Principal = Depends(require("users.manage")),
                           s: Session = Depends(get_session)):
    a = s.get(ServiceAccount, account_id)
    if a is None:
        raise HTTPException(404, "service account not found")
    before = _svc(a)
    if body.status in ("active", "disabled"):
        a.status = body.status
    if body.permissions is not None:
        if set(body.permissions) - set(PERMISSIONS) or "users.manage" in body.permissions:
            raise HTTPException(400, "invalid permissions")
        a.permissions = body.permissions
    if body.description is not None:
        a.description = body.description
    audit.record(s, actor=p.username, action="service_account.updated", entity_type="service_account",
                 entity_id=a.name, before=before, after=_svc(a))
    s.commit()
    return _svc(a)


@router.post("/service-accounts/{account_id}/rotate")
def rotate_token(account_id: int, p: Principal = Depends(require("users.manage")), s: Session = Depends(get_session)):
    a = s.get(ServiceAccount, account_id)
    if a is None:
        raise HTTPException(404, "service account not found")
    token, digest, prefix = new_service_token()
    a.token_hash, a.token_prefix = digest, prefix
    audit.record(s, actor=p.username, action="service_account.rotated", entity_type="service_account", entity_id=a.name)
    s.commit()
    return {**_svc(a), "token": token, "token_note": "Shown once. The previous token no longer works."}


# ------------------------------------------------------------------ risk model
class RiskModelIn(BaseModel):
    name: str | None = None
    weights: dict
    thresholds: dict = {}
    notes: str | None = None


def _model(m: RiskModel) -> dict:
    return {"id": m.id, "version": m.version, "name": m.name, "weights": m.weights, "thresholds": m.thresholds,
            "active": m.active, "notes": m.notes, "created_by": m.created_by, "created_at": m.created_at}


@router.get("/risk-model")
def risk_model(_: Principal = Depends(require("admin.view")), s: Session = Depends(get_session)):
    active = active_model(s)
    s.commit()
    return {"active": _model(active), "versions": [_model(m) for m in s.scalars(
        select(RiskModel).order_by(RiskModel.version.desc()))], "defaults": {"weights": DEFAULT_WEIGHTS,
                                                                            "thresholds": DEFAULT_THRESHOLDS},
            "inputs": {"cvss": "CVSS base score / 10", "kev": "CISA KEV listed", "epss": "EPSS probability",
                       "asset_context": "breadth, servers, catalogue business criticality",
                       "fix_available": "source-stated fixed version", "age": "days since publication"}}


@router.post("/risk-model/preview")
def preview_model(body: RiskModelIn, _: Principal = Depends(require("admin.view")), s: Session = Depends(get_session)):
    try:
        validate_model(body.weights, body.thresholds)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    current = active_model(s)
    moved = {"critical": 0, "high": 0, "medium": 0, "low": 0}
    changes = 0
    sample = []
    for x, v in s.execute(select(Exposure, Vulnerability).join(Vulnerability, Vulnerability.id == Exposure.vulnerability_id)
                          .where(Exposure.status == "open")).all():
        score, band, _e = compute(exposure_inputs(x, v), body.weights, {**DEFAULT_THRESHOLDS, **body.thresholds})
        moved[band] += 1
        if band != x.risk_band:
            changes += 1
            if len(sample) < 10:
                sample.append({"cve_id": v.cve_id, "exposure_id": x.id, "from": x.risk_band, "to": band,
                               "score_before": x.risk_score, "score_after": score})
    return {"current_version": current.version, "bands_after": moved, "exposures_changing_band": changes,
            "sample": sample}


@router.post("/risk-model")
def save_model(body: RiskModelIn, p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    try:
        validate_model(body.weights, body.thresholds)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    current = active_model(s)
    version = (s.scalar(select(func.max(RiskModel.version))) or 0) + 1
    current.active = False
    m = RiskModel(version=version, name=body.name or current.name, weights=body.weights,
                  thresholds={**DEFAULT_THRESHOLDS, **body.thresholds}, active=True, notes=body.notes,
                  created_by=p.username)
    s.add(m)
    s.flush()
    audit.record(s, actor=p.username, action="risk_model.changed", entity_type="risk_model", entity_id=version,
                 before=_model(current), after=_model(m), reason=body.notes)
    job = queue.enqueue(s, "risk_recalculate", {"model_version": version}, priority=40,
                        idempotency_key="risk_recalculate", created_by=p.username)
    s.commit()
    return {**_model(m), "recalculation_job_id": job.id}


# ------------------------------------------------------------------ alerts
class AlertRuleIn(BaseModel):
    name: str | None = None
    description: str | None = None
    kind: str | None = None
    condition: dict | None = None
    severity: str | None = None
    channels: list[str] | None = None
    enabled: bool | None = None
    cooldown_minutes: int | None = None


ALERT_KINDS = ("new_critical_exposure", "new_kev_exposure", "epss_threshold", "critical_software_discovered",
               "applicability_changed", "bundle_import_failed", "intelligence_stale", "coverage_gap", "inventory_stale",
               "exception_expiring", "remediation_overdue")
CHANNELS = ("in_app", "syslog", "webhook", "email")


def _rule(r: AlertRule) -> dict:
    return {"id": r.id, "name": r.name, "description": r.description, "kind": r.kind, "condition": r.condition,
            "severity": r.severity, "channels": r.channels, "enabled": r.enabled, "cooldown_minutes": r.cooldown_minutes,
            "last_fired_at": r.last_fired_at, "updated_at": r.updated_at}


@router.get("/alert-rules")
def alert_rules(_: Principal = Depends(require("admin.view")), s: Session = Depends(get_session)):
    a = settings.alerts
    return {"rules": [_rule(r) for r in s.scalars(select(AlertRule).order_by(AlertRule.id))], "kinds": ALERT_KINDS,
            "channels": [{"key": "in_app", "available": True}, {"key": "syslog", "available": a.syslog.enabled},
                         {"key": "webhook", "available": a.webhook.enabled}, {"key": "email", "available": a.smtp.enabled}]}


def _check_rule(body: AlertRuleIn):
    if body.kind is not None and body.kind not in ALERT_KINDS:
        raise HTTPException(400, f"kind must be one of {ALERT_KINDS}")
    if body.channels is not None and (set(body.channels) - set(CHANNELS) or "in_app" not in body.channels):
        raise HTTPException(400, "channels must include in_app and only use in_app, syslog, webhook, email")
    if body.severity is not None and body.severity not in ("critical", "high", "medium", "low"):
        raise HTTPException(400, "severity must be critical, high, medium or low")


@router.post("/alert-rules")
def create_alert_rule(body: AlertRuleIn, p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    _check_rule(body)
    if not body.name or not body.kind:
        raise HTTPException(400, "name and kind are required")
    r = AlertRule(created_by=p.username, **{k: v for k, v in body.model_dump().items() if v is not None})
    s.add(r)
    s.flush()
    audit.record(s, actor=p.username, action="alert_rule.created", entity_type="alert_rule", entity_id=r.id, after=_rule(r))
    s.commit()
    return _rule(r)


@router.patch("/alert-rules/{rule_id}")
def update_alert_rule(rule_id: int, body: AlertRuleIn, p: Principal = Depends(require("admin.manage")),
                      s: Session = Depends(get_session)):
    _check_rule(body)
    r = s.get(AlertRule, rule_id)
    if r is None:
        raise HTTPException(404, "rule not found")
    before = _rule(r)
    for k, v in body.model_dump(exclude_unset=True).items():
        setattr(r, k, v)
    audit.record(s, actor=p.username, action="alert_rule.updated", entity_type="alert_rule", entity_id=r.id,
                 before=before, after=_rule(r))
    s.commit()
    return _rule(r)


@router.get("/alerts")
def alerts(page: Page = Depends(), unacknowledged: bool = False, _: Principal = Depends(require("dashboard.view")),
           s: Session = Depends(get_session)):
    q = select(Alert).order_by(Alert.created_at.desc())
    if unacknowledged:
        q = q.where(Alert.acknowledged_at.is_(None))
    out = paginate(s, q, page, lambda r: {
        "id": r[0].id, "kind": r[0].kind, "severity": r[0].severity, "title": r[0].title, "body": r[0].body,
        "entity_type": r[0].entity_type, "entity_id": r[0].entity_id, "created_at": r[0].created_at,
        "acknowledged_by": r[0].acknowledged_by, "acknowledged_at": r[0].acknowledged_at, "delivery": r[0].delivery})
    out["unacknowledged"] = s.scalar(select(func.count()).select_from(Alert).where(Alert.acknowledged_at.is_(None)))
    return out


@router.post("/alerts/{alert_id}/ack")
def ack(alert_id: int, p: Principal = Depends(require("dashboard.view")), s: Session = Depends(get_session)):
    a = s.get(Alert, alert_id)
    if a is None:
        raise HTTPException(404, "alert not found")
    if a.acknowledged_at is None:
        a.acknowledged_by, a.acknowledged_at = p.username, _now()
    s.commit()
    return {"ok": True}


@router.post("/alerts/ack-all")
def ack_all(p: Principal = Depends(require("dashboard.view")), s: Session = Depends(get_session)):
    n = 0
    for a in s.scalars(select(Alert).where(Alert.acknowledged_at.is_(None))):
        a.acknowledged_by, a.acknowledged_at = p.username, _now()
        n += 1
    s.commit()
    return {"acknowledged": n}


# ------------------------------------------------------------------ settings (policies)
SETTING_KEYS = {"retention", "sla_days"}


@router.get("/settings")
def get_settings(_: Principal = Depends(require("admin.view")), s: Session = Depends(get_session)):
    return {r.key: {"value": r.value, "updated_by": r.updated_by, "updated_at": r.updated_at}
            for r in s.scalars(select(ApplicationSetting).where(ApplicationSetting.key.in_(SETTING_KEYS)))} | {
        "freshness": {"value": settings.freshness.model_dump(), "source": "config.yaml"}}


@router.put("/settings/{key}")
def put_setting(key: str, body: dict, p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    if key not in SETTING_KEYS:
        raise HTTPException(400, f"editable settings: {sorted(SETTING_KEYS)}")
    row = s.get(ApplicationSetting, key)
    if row is None:
        from app.bootstrap import DEFAULT_SETTINGS
        row = ApplicationSetting(key=key, value=dict(DEFAULT_SETTINGS[key]))
        s.add(row)
    current = dict(row.value)
    unknown = set(body) - set(current)
    if unknown:
        raise HTTPException(400, f"unknown fields {sorted(unknown)}")
    if key == "retention" and body.get("vulnerability_records", "forever") != "forever":
        raise HTTPException(400, "vulnerability records are never aged out (old software can still exist)")
    if key == "sla_days" and any(not isinstance(v, int) or not 1 <= v <= 730 for v in body.values()):
        raise HTTPException(400, "SLA days must be whole numbers between 1 and 730")
    new = {**current, **body}
    audit.record(s, actor=p.username, action="setting.changed", entity_type="setting", entity_id=key, before=current,
                 after=new)
    row.value, row.updated_by = new, p.username
    s.commit()
    return {"key": key, "value": new}


# ------------------------------------------------------------------ tags / taxonomy
class TagIn(BaseModel):
    name: str
    category: str = "custom"
    color: str = "#1B6B4A"
    description: str | None = None


@router.get("/tags")
def tags(_: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    counts = dict(s.execute(select(EntityTag.tag_id, func.count()).group_by(EntityTag.tag_id)).all())
    return [{"id": t.id, "name": t.name, "category": t.category, "color": t.color, "description": t.description,
             "uses": counts.get(t.id, 0)} for t in s.scalars(select(Tag).order_by(Tag.category, Tag.name))]


@router.post("/tags")
def create_tag(body: TagIn, p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    if s.scalar(select(Tag).where(Tag.name == body.name.strip())):
        raise HTTPException(400, "tag exists")
    if body.category not in ("custom", "taxonomy"):
        raise HTTPException(400, "category must be custom or taxonomy")
    t = Tag(name=body.name.strip()[:64], category=body.category, color=body.color[:16], description=body.description)
    s.add(t)
    s.flush()
    audit.record(s, actor=p.username, action="tag.created", entity_type="tag", entity_id=t.id, after=body.model_dump())
    s.commit()
    return {"id": t.id}


@router.delete("/tags/{tag_id}")
def delete_tag(tag_id: int, p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    t = s.get(Tag, tag_id)
    if t is None:
        raise HTTPException(404, "tag not found")
    audit.record(s, actor=p.username, action="tag.deleted", entity_type="tag", entity_id=t.id, before={"name": t.name})
    s.delete(t)
    s.commit()
    return {"ok": True}


# ------------------------------------------------------------------ audit log
@router.get("/audit")
def audit_log(page: Page = Depends(), actor: str | None = None, action: str | None = None,
              entity_type: str | None = None, entity_id: str | None = None, since: datetime | None = None,
              _: Principal = Depends(require("audit.view")), s: Session = Depends(get_session)):
    q = select(AuditEvent).order_by(AuditEvent.at.desc())
    if actor:
        q = q.where(AuditEvent.actor.ilike(f"%{actor}%"))
    if action:
        q = q.where(AuditEvent.action.ilike(f"{action}%"))
    if entity_type:
        q = q.where(AuditEvent.entity_type == entity_type)
    if entity_id:
        q = q.where(AuditEvent.entity_id == entity_id)
    if since:
        q = q.where(AuditEvent.at >= since)
    return paginate(s, q, page, lambda r: {
        "id": r[0].id, "at": r[0].at, "actor": r[0].actor, "actor_type": r[0].actor_type, "action": r[0].action,
        "entity_type": r[0].entity_type, "entity_id": r[0].entity_id, "before": r[0].before, "after": r[0].after,
        "reason": r[0].reason, "ip": r[0].ip, "request_id": r[0].request_id})


@router.get("/audit/export")
def audit_export(since: datetime | None = None, p: Principal = Depends(require("audit.view")),
                 s: Session = Depends(get_session)):
    q = select(AuditEvent).order_by(AuditEvent.at.desc()).limit(200_000)
    if since:
        q = q.where(AuditEvent.at >= since)
    rows = [(e.at, e.actor, e.actor_type, e.action, e.entity_type, e.entity_id, e.reason, e.ip) for e in s.scalars(q)]
    audit.record(s, actor=p.username, action="audit.exported", after={"rows": len(rows)})
    s.commit()
    return csv_response("audit-log.csv", ["at", "actor", "actor_type", "action", "entity_type", "entity_id", "reason",
                                          "ip"], rows)


# ------------------------------------------------------------------ jobs & reconciliation
@router.get("/jobs")
def jobs(page: Page = Depends(), status: str | None = None, kind: str | None = None,
         _: Principal = Depends(require("admin.view")), s: Session = Depends(get_session)):
    q = select(Job).order_by(Job.id.desc())
    if status:
        q = q.where(Job.status == status)
    if kind:
        q = q.where(Job.kind == kind)
    return paginate(s, q, page, lambda r: {
        "id": r[0].id, "kind": r[0].kind, "status": r[0].status, "attempts": r[0].attempts,
        "max_attempts": r[0].max_attempts, "created_at": r[0].created_at, "started_at": r[0].started_at,
        "finished_at": r[0].finished_at, "run_after": r[0].run_after, "last_error": (r[0].last_error or "")[:2000],
        "progress": r[0].progress, "result": r[0].result, "created_by": r[0].created_by, "payload": r[0].payload})


@router.post("/jobs/{job_id}/retry")
def retry_job(job_id: int, p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    try:
        job = queue.retry(s, job_id, p.username)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit.record(s, actor=p.username, action="job.retried", entity_type="job", entity_id=job_id)
    s.commit()
    return {"ok": True, "job_id": job.id}


@router.post("/jobs/{job_id}/cancel")
def cancel_job(job_id: int, p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    try:
        queue.cancel(s, job_id)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit.record(s, actor=p.username, action="job.cancelled", entity_type="job", entity_id=job_id)
    s.commit()
    return {"ok": True}


@router.post("/reconcile")
def reconcile(p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    job = queue.enqueue(s, "reconciliation", {"trigger": "manual", "actor": p.username}, priority=50,
                        idempotency_key="reconciliation:manual", created_by=p.username)
    audit.record(s, actor=p.username, action="matching.reconciliation_requested", after={"job_id": job.id})
    s.commit()
    return {"job_id": job.id}


@router.get("/reconciliation-runs")
def reconciliation_runs(_: Principal = Depends(require("admin.view")), s: Session = Depends(get_session)):
    return [{"id": r.id, "trigger": r.trigger, "status": r.status, "started_at": r.started_at,
             "finished_at": r.finished_at, "versions_checked": r.versions_checked, "pairs_evaluated": r.pairs_evaluated,
             "created": r.created, "resolved": r.resolved, "changed": r.changed, "reviews_opened": r.reviews_opened,
             "drift": r.drift[:20], "error": r.error}
            for r in s.scalars(select(ReconciliationRun).order_by(ReconciliationRun.id.desc()).limit(20))]


# ------------------------------------------------------------------ configuration export
@router.get("/config/export")
def config_export(p: Principal = Depends(require("admin.manage")), s: Session = Depends(get_session)):
    """Effective non-secret configuration and DB policies (no secrets, no keys)."""
    cfg = settings.cfg.model_dump()
    cfg["ai"] = {k: {kk: vv for kk, vv in (v or {}).items()} for k, v in cfg.get("ai", {}).items()}
    audit.record(s, actor=p.username, action="config.exported")
    s.commit()
    return {"exported_at": _now(), "config_files": settings.config_files_loaded,
            "config": cfg,
            "risk_model": _model(active_model(s)),
            "alert_rules": [_rule(r) for r in s.scalars(select(AlertRule))],
            "policies": {r.key: r.value for r in s.scalars(select(ApplicationSetting))},
            "mapping_rules": [{"name": r.name, "name_pattern": r.name_pattern, "publisher_pattern": r.publisher_pattern,
                               "version_pattern": r.version_pattern, "product_id": r.product_id, "status": r.status,
                               "source": r.source} for r in s.scalars(select(SoftwareMappingRule).where(
                                   SoftwareMappingRule.source == "analyst"))],
            "tags": [{"name": t.name, "category": t.category} for t in s.scalars(select(Tag))]}

