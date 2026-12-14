"""Remediation campaigns/tasks and risk exceptions. Every change is audited; exceptions always expire
and need an approver other than the requester (segregation of duties)."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from sqlalchemy import select
from sqlalchemy.orm import Session

from app import audit
from app.exposures.maintenance import refresh_exception_state, refresh_remediation_state
from app.models import (ExceptionDecision, Exposure, ExposureEvent, RemediationCampaign, RemediationNote,
                        RemediationTask, RiskException)

PRIORITIES = ("critical", "high", "medium", "low")
TASK_STATUSES = ("not_started", "planned", "in_progress", "blocked", "completed", "cancelled")
CAMPAIGN_STATUSES = ("planned", "active", "completed", "cancelled")
MAX_EXCEPTION_DAYS = 365

TASK_FIELDS = ("title", "recommended_fix", "owner", "priority", "status", "due_date", "manual_progress",
               "campaign_id", "asset_scope")
CAMPAIGN_FIELDS = ("name", "description", "owner", "status", "priority", "due_date")


class RemediationError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _check(value, allowed, field):
    if value is not None and value not in allowed:
        raise RemediationError(f"{field} must be one of {', '.join(allowed)}")


# ---------------------------------------------------------------------------- campaigns
def save_campaign(s: Session, data: dict, *, actor: str, campaign_id: int | None = None) -> RemediationCampaign:
    _check(data.get("status"), CAMPAIGN_STATUSES, "status")
    _check(data.get("priority"), PRIORITIES, "priority")
    if campaign_id:
        c = s.get(RemediationCampaign, campaign_id)
        if c is None:
            raise RemediationError("campaign not found")
        before = audit.snapshot(c, list(CAMPAIGN_FIELDS))
    else:
        if not (data.get("name") or "").strip():
            raise RemediationError("campaign name is required")
        c = RemediationCampaign(created_by=actor, name=data["name"].strip())
        s.add(c)
        before = None
    for k in CAMPAIGN_FIELDS:
        if k in data:
            setattr(c, k, data[k])
    if c.status in ("completed", "cancelled") and c.closed_at is None:
        c.closed_at = _now()
    s.flush()
    audit.record(s, actor=actor, action="campaign.updated" if before else "campaign.created", entity_type="campaign",
                 entity_id=c.id, before=before, after=audit.snapshot(c, list(CAMPAIGN_FIELDS)))
    return c


# ---------------------------------------------------------------------------- tasks
def save_task(s: Session, data: dict, *, actor: str, task_id: int | None = None) -> RemediationTask:
    _check(data.get("status"), TASK_STATUSES, "status")
    _check(data.get("priority"), PRIORITIES, "priority")
    if data.get("manual_progress") is not None and not 0 <= float(data["manual_progress"]) <= 100:
        raise RemediationError("manual_progress must be between 0 and 100")
    if task_id:
        t = s.get(RemediationTask, task_id)
        if t is None:
            raise RemediationError("task not found")
        before = audit.snapshot(t, list(TASK_FIELDS))
    else:
        x = s.get(Exposure, data.get("exposure_id")) if data.get("exposure_id") else None
        if data.get("exposure_id") and x is None:
            raise RemediationError("exposure not found")
        if not (data.get("title") or "").strip():
            raise RemediationError("task title is required")
        t = RemediationTask(created_by=actor, title=data["title"].strip(), exposure_id=x.id if x else None,
                            baseline_asset_count=x.asset_count if x else None)
        s.add(t)
        before = None
    for k in TASK_FIELDS:
        if k == "title":
            if task_id and (data.get("title") or "").strip():
                t.title = data["title"].strip()
        elif k in data:
            setattr(t, k, data[k])
    if t.status == "completed" and t.completed_at is None:
        t.completed_at = _now()
    elif t.status != "completed":
        t.completed_at = None
    s.flush()
    if t.exposure_id:
        s.add(ExposureEvent(exposure_id=t.exposure_id, event="remediation_" + ("updated" if before else "created"),
                            cause_type="analyst", cause_ref=str(t.id), details={"status": t.status, "by": actor}))
    audit.record(s, actor=actor, action="task.updated" if before else "task.created", entity_type="remediation_task",
                 entity_id=t.id, before=before, after=audit.snapshot(t, list(TASK_FIELDS)))
    refresh_remediation_state(s)
    return t


def task_progress(t: RemediationTask, x: Exposure | None) -> float:
    """Manual progress when set; otherwise derived from the exposure: resolved = 100 %, else the share of
    assets that no longer have the vulnerable software since the task was created."""
    if t.status == "completed":
        return 100.0
    if t.manual_progress is not None:
        return float(t.manual_progress)
    if x is None:
        return 0.0
    if x.status == "resolved":
        return 100.0
    if t.baseline_asset_count:
        return round(max(0.0, min(100.0, 100 * (1 - x.asset_count / t.baseline_asset_count))), 1)
    return 0.0


def add_note(s: Session, *, actor: str, body: str, task_id: int | None = None, campaign_id: int | None = None):
    if not (body or "").strip():
        raise RemediationError("note is empty")
    n = RemediationNote(task_id=task_id, campaign_id=campaign_id, author=actor, body=body.strip()[:8000])
    s.add(n)
    return n


# ---------------------------------------------------------------------------- exceptions
def request_exception(s: Session, data: dict, *, actor: str) -> RiskException:
    x = s.get(Exposure, data.get("exposure_id"))
    if x is None:
        raise RemediationError("exposure not found")
    try:
        expires = date.fromisoformat(str(data.get("expires_at")))
    except ValueError as exc:
        raise RemediationError("expires_at must be a date (YYYY-MM-DD)") from exc
    today = _now().date()
    if expires <= today:
        raise RemediationError("an exception must expire in the future")
    if expires > today + timedelta(days=MAX_EXCEPTION_DAYS):
        raise RemediationError(f"exceptions may last at most {MAX_EXCEPTION_DAYS} days")
    if not (data.get("justification") or "").strip():
        raise RemediationError("a business justification is required")
    scope = data.get("asset_scope")
    if scope is not None and (not isinstance(scope, list) or not all(isinstance(a, int) for a in scope)):
        raise RemediationError("asset_scope must be null (all affected assets) or a list of asset ids")
    approver = (data.get("approver") or "").strip() or None
    if approver and approver == actor:
        raise RemediationError("the requester cannot be the approver")
    e = RiskException(exposure_id=x.id, asset_scope=scope, justification=data["justification"].strip(),
                      compensating_controls=(data.get("compensating_controls") or "").strip() or None,
                      requested_by=actor, approver=approver, status="requested", expires_at=expires)
    s.add(e)
    s.flush()
    s.add(ExceptionDecision(exception_id=e.id, action="submitted", actor=actor, note=data.get("note")))
    s.add(ExposureEvent(exposure_id=x.id, event="exception_requested", cause_type="analyst", cause_ref=str(e.id),
                        details={"by": actor, "expires_at": expires}))
    audit.record(s, actor=actor, action="exception.requested", entity_type="exception", entity_id=e.id,
                 after={"exposure_id": x.id, "expires_at": expires, "scope": scope, "approver": approver})
    refresh_exception_state(s)
    return e


def decide_exception(s: Session, exception_id: int, *, actor: str, approve: bool, note: str | None) -> RiskException:
    e = s.get(RiskException, exception_id)
    if e is None:
        raise RemediationError("exception not found")
    if e.status != "requested":
        raise RemediationError(f"exception is {e.status}; only requested exceptions can be decided")
    if e.requested_by == actor:
        raise RemediationError("the requester cannot approve or reject their own exception")
    if e.approver and e.approver != actor:
        raise RemediationError(f"this exception is assigned to {e.approver}")
    if e.expires_at <= _now().date():
        raise RemediationError("the requested expiry date has passed; ask for a new request")
    before = {"status": e.status}
    e.status = "approved" if approve else "rejected"
    e.decided_by, e.decided_at, e.decision_note = actor, _now(), note
    s.add(ExceptionDecision(exception_id=e.id, action=e.status, actor=actor, note=note))
    s.add(ExposureEvent(exposure_id=e.exposure_id, event=f"exception_{e.status}", cause_type="analyst",
                        cause_ref=str(e.id), details={"by": actor}))
    audit.record(s, actor=actor, action=f"exception.{e.status}", entity_type="exception", entity_id=e.id,
                 before=before, after={"status": e.status}, reason=note)
    refresh_exception_state(s)
    return e


def revoke_exception(s: Session, exception_id: int, *, actor: str, note: str | None) -> RiskException:
    e = s.get(RiskException, exception_id)
    if e is None or e.status not in ("approved", "requested"):
        raise RemediationError("only requested or approved exceptions can be revoked")
    before = {"status": e.status}
    e.status = "revoked"
    s.add(ExceptionDecision(exception_id=e.id, action="revoked", actor=actor, note=note))
    s.add(ExposureEvent(exposure_id=e.exposure_id, event="exception_revoked", cause_type="analyst",
                        cause_ref=str(e.id), details={"by": actor}))
    audit.record(s, actor=actor, action="exception.revoked", entity_type="exception", entity_id=e.id,
                 before=before, after={"status": "revoked"}, reason=note)
    refresh_exception_state(s)
    return e


def exposure_open_tasks(s: Session, exposure_id: int) -> list[RemediationTask]:
    return s.scalars(select(RemediationTask).where(RemediationTask.exposure_id == exposure_id)).all()
