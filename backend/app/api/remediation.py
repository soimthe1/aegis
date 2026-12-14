"""Remediation campaigns, tasks and risk exceptions."""
from __future__ import annotations

from datetime import date

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import func, select, text
from sqlalchemy.orm import Session

from app.api.common import Page, paginate
from app.auth.core import Principal, require
from app.auth.rbac import ROLES
from app.db import get_session
from app.models import (AuditEvent, ExceptionDecision, Exposure, RemediationCampaign, RemediationNote, RemediationTask,
                        RiskException, SoftwareProduct, SoftwareVersion, UserAccount, Vulnerability)
from app.remediation import service as svc
from app.reports import analytics as A

router = APIRouter(prefix="/api/remediation", tags=["remediation"])


def _err(exc: Exception) -> HTTPException:
    return HTTPException(400, str(exc))


@router.get("/summary")
def summary(_: Principal = Depends(require("remediation.view")), s: Session = Depends(get_session)):
    t = s.execute(text("""
        SELECT count(*) FILTER (WHERE status NOT IN ('completed','cancelled')) AS open,
               count(*) FILTER (WHERE status = 'in_progress') AS in_progress,
               count(*) FILTER (WHERE due_date < CURRENT_DATE AND status NOT IN ('completed','cancelled')) AS overdue
        FROM remediation_task""")).mappings().one()
    e = s.execute(text("""SELECT count(*) FILTER (WHERE status = 'approved') AS active,
                                 count(*) FILTER (WHERE status = 'approved' AND expires_at <= CURRENT_DATE + 30) AS expiring,
                                 count(*) FILTER (WHERE status = 'requested') AS pending
                          FROM risk_exception""")).mappings().one()
    sla = A.sla_days(s)
    posture = s.execute(text("""
        SELECT count(*) FILTER (WHERE status = 'resolved' AND resolved_at >= now() - interval '90 days') AS resolved,
               count(*) FILTER (WHERE status = 'open' AND exception_state = 'active') AS exception,
               count(*) FILTER (WHERE status = 'open' AND exception_state <> 'active' AND remediation_state = 'in_progress') AS in_progress,
               count(*) FILTER (WHERE status = 'open' AND exception_state <> 'active' AND remediation_state = 'planned') AS planned,
               count(*) FILTER (WHERE status = 'open' AND exception_state <> 'active' AND remediation_state IN ('none','completed')
                                AND now() - first_detected_at > make_interval(days => CASE risk_band
                                    WHEN 'critical' THEN :c WHEN 'high' THEN :h WHEN 'medium' THEN :m ELSE :l END)) AS overdue,
               count(*) FILTER (WHERE status = 'open' AND exception_state <> 'active' AND remediation_state IN ('none','completed')
                                AND now() - first_detected_at <= make_interval(days => CASE risk_band
                                    WHEN 'critical' THEN :c WHEN 'high' THEN :h WHEN 'medium' THEN :m ELSE :l END)) AS untracked,
               count(*) FILTER (WHERE status = 'open' AND first_unaffected_version IS NOT NULL) AS fix_known
        FROM exposure"""), {"c": sla["critical"], "h": sla["high"], "m": sla["medium"], "l": sla["low"]}).mappings().one()
    return {"tasks": dict(t), "exceptions": dict(e), "posture": dict(posture), "sla": A.sla_performance(s),
            "aging": A.aging(s), "sla_days": sla}


# ------------------------------------------------------------------ campaigns
class CampaignIn(BaseModel):
    name: str | None = None
    description: str | None = None
    owner: str | None = None
    status: str | None = None
    priority: str | None = None
    due_date: date | None = None


def _campaign(s: Session, c: RemediationCampaign) -> dict:
    stats = s.execute(text("""SELECT count(*) AS tasks, count(*) FILTER (WHERE status = 'completed') AS done,
                                     count(*) FILTER (WHERE due_date < CURRENT_DATE AND status NOT IN ('completed','cancelled')) AS overdue
                              FROM remediation_task WHERE campaign_id = :c AND status <> 'cancelled'"""), {"c": c.id}).mappings().one()
    return {"id": c.id, "name": c.name, "description": c.description, "owner": c.owner, "status": c.status,
            "priority": c.priority, "due_date": c.due_date, "created_by": c.created_by, "created_at": c.created_at,
            "closed_at": c.closed_at, "tasks": stats["tasks"], "tasks_done": stats["done"], "overdue": stats["overdue"],
            "progress": round(100 * stats["done"] / stats["tasks"], 1) if stats["tasks"] else 0.0}


@router.get("/campaigns")
def campaigns(status: str | None = None, _: Principal = Depends(require("remediation.view")),
              s: Session = Depends(get_session)):
    q = select(RemediationCampaign).order_by(RemediationCampaign.created_at.desc())
    if status:
        q = q.where(RemediationCampaign.status == status)
    return [_campaign(s, c) for c in s.scalars(q)]


@router.post("/campaigns")
def create_campaign(body: CampaignIn, p: Principal = Depends(require("remediation.manage")),
                    s: Session = Depends(get_session)):
    try:
        c = svc.save_campaign(s, body.model_dump(exclude_unset=True), actor=p.username)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return _campaign(s, c)


@router.get("/campaigns/{campaign_id}")
def campaign_detail(campaign_id: int, _: Principal = Depends(require("remediation.view")),
                    s: Session = Depends(get_session)):
    c = s.get(RemediationCampaign, campaign_id)
    if c is None:
        raise HTTPException(404, "campaign not found")
    tasks = _tasks_query(s, campaign_id=campaign_id)
    notes = s.scalars(select(RemediationNote).where(RemediationNote.campaign_id == c.id)
                      .order_by(RemediationNote.created_at.desc())).all()
    history = s.scalars(select(AuditEvent).where(AuditEvent.entity_type == "campaign",
                                                 AuditEvent.entity_id == str(c.id)).order_by(AuditEvent.at.desc())).all()
    return {**_campaign(s, c), "task_list": tasks,
            "notes": [{"author": n.author, "body": n.body, "at": n.created_at} for n in notes],
            "history": [{"at": h.at, "actor": h.actor, "action": h.action, "after": h.after} for h in history]}


@router.patch("/campaigns/{campaign_id}")
def update_campaign(campaign_id: int, body: CampaignIn, p: Principal = Depends(require("remediation.manage")),
                    s: Session = Depends(get_session)):
    try:
        c = svc.save_campaign(s, body.model_dump(exclude_unset=True), actor=p.username, campaign_id=campaign_id)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return _campaign(s, c)


# ------------------------------------------------------------------ tasks
class TaskIn(BaseModel):
    title: str | None = None
    exposure_id: int | None = None
    campaign_id: int | None = None
    recommended_fix: str | None = None
    owner: str | None = None
    priority: str | None = None
    status: str | None = None
    due_date: date | None = None
    manual_progress: float | None = None
    asset_scope: list[int] | None = None


class NoteIn(BaseModel):
    body: str


def _tasks_query(s: Session, *, campaign_id: int | None = None, status: str | None = None, owner: str | None = None,
                 overdue: bool | None = None, priority: str | None = None, exposure_id: int | None = None) -> list[dict]:
    q = (select(RemediationTask, Exposure, Vulnerability, SoftwareVersion, SoftwareProduct, RemediationCampaign)
         .join(Exposure, Exposure.id == RemediationTask.exposure_id, isouter=True)
         .join(Vulnerability, Vulnerability.id == Exposure.vulnerability_id, isouter=True)
         .join(SoftwareVersion, SoftwareVersion.id == Exposure.software_version_id, isouter=True)
         .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id, isouter=True)
         .join(RemediationCampaign, RemediationCampaign.id == RemediationTask.campaign_id, isouter=True))
    if campaign_id:
        q = q.where(RemediationTask.campaign_id == campaign_id)
    if status:
        q = q.where(RemediationTask.status == status)
    if owner:
        q = q.where(RemediationTask.owner == owner)
    if priority:
        q = q.where(RemediationTask.priority == priority)
    if exposure_id:
        q = q.where(RemediationTask.exposure_id == exposure_id)
    if overdue:
        q = q.where(RemediationTask.due_date < func.current_date(),
                    RemediationTask.status.not_in(("completed", "cancelled")))
    q = q.order_by(RemediationTask.due_date.asc().nulls_last(), RemediationTask.id)
    return [_task(*r) for r in s.execute(q).all()]


def _task(t, x, v, sv, p, c) -> dict:
    return {"id": t.id, "title": t.title, "status": t.status, "priority": t.priority, "owner": t.owner,
            "due_date": t.due_date, "recommended_fix": t.recommended_fix, "campaign_id": t.campaign_id,
            "campaign": c.name if c else None, "exposure_id": t.exposure_id, "cve_id": v.cve_id if v else None,
            "product": f"{p.vendor} {p.product}" if p else None, "version": sv.version if sv else None,
            "asset_scope": "all affected" if t.asset_scope is None else f"{len(t.asset_scope)} assets",
            "assets": x.asset_count if x else None, "baseline_assets": t.baseline_asset_count,
            "progress": svc.task_progress(t, x), "progress_mode": "manual" if t.manual_progress is not None else "derived",
            "exposure_status": x.status if x else None, "created_by": t.created_by, "created_at": t.created_at,
            "completed_at": t.completed_at,
            "overdue": bool(t.due_date and t.due_date < date.today() and t.status not in ("completed", "cancelled"))}


@router.get("/tasks")
def tasks(page: Page = Depends(), status: str | None = None, owner: str | None = None, overdue: bool | None = None,
          priority: str | None = None, campaign_id: int | None = None, exposure_id: int | None = None,
          _: Principal = Depends(require("remediation.view")), s: Session = Depends(get_session)):
    rows = _tasks_query(s, status=status, owner=owner, overdue=overdue, priority=priority, campaign_id=campaign_id,
                        exposure_id=exposure_id)
    start = page.offset
    return {"items": rows[start:start + page.page_size], "total": len(rows), "page": page.page,
            "page_size": page.page_size, "pages": (len(rows) + page.page_size - 1) // page.page_size if rows else 0}


@router.post("/tasks")
def create_task(body: TaskIn, p: Principal = Depends(require("remediation.manage")), s: Session = Depends(get_session)):
    data = body.model_dump(exclude_unset=True)
    if body.exposure_id and not body.title:
        x = s.get(Exposure, body.exposure_id)
        if x is not None:
            v = s.get(Vulnerability, x.vulnerability_id)
            sv = s.get(SoftwareVersion, x.software_version_id)
            pr = s.get(SoftwareProduct, sv.product_id)
            data["title"] = f"{v.cve_id} - {pr.vendor} {pr.product} {sv.version}"
            if "recommended_fix" not in data:
                data["recommended_fix"] = (f"Upgrade to {x.first_unaffected_version} or later (source-stated first "
                                           f"unaffected version)" if x.first_unaffected_version else
                                           "No confirmed fixed version available; follow vendor guidance")
    try:
        t = svc.save_task(s, data, actor=p.username)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return {"id": t.id}


@router.get("/tasks/{task_id}")
def task_detail(task_id: int, _: Principal = Depends(require("remediation.view")), s: Session = Depends(get_session)):
    rows = [r for r in _tasks_query(s) if r["id"] == task_id]
    if not rows:
        raise HTTPException(404, "task not found")
    notes = s.scalars(select(RemediationNote).where(RemediationNote.task_id == task_id)
                      .order_by(RemediationNote.created_at.desc())).all()
    history = s.scalars(select(AuditEvent).where(AuditEvent.entity_type == "remediation_task",
                                                 AuditEvent.entity_id == str(task_id)).order_by(AuditEvent.at.desc())).all()
    return {**rows[0], "notes": [{"author": n.author, "body": n.body, "at": n.created_at} for n in notes],
            "history": [{"at": h.at, "actor": h.actor, "action": h.action, "before": h.before, "after": h.after}
                        for h in history]}


@router.patch("/tasks/{task_id}")
def update_task(task_id: int, body: TaskIn, p: Principal = Depends(require("remediation.manage")),
                s: Session = Depends(get_session)):
    try:
        svc.save_task(s, body.model_dump(exclude_unset=True), actor=p.username, task_id=task_id)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return {"ok": True}


@router.post("/tasks/{task_id}/notes")
def task_note(task_id: int, body: NoteIn, p: Principal = Depends(require("remediation.manage")),
              s: Session = Depends(get_session)):
    try:
        svc.add_note(s, actor=p.username, body=body.body, task_id=task_id)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return {"ok": True}


@router.post("/campaigns/{campaign_id}/notes")
def campaign_note(campaign_id: int, body: NoteIn, p: Principal = Depends(require("remediation.manage")),
                  s: Session = Depends(get_session)):
    try:
        svc.add_note(s, actor=p.username, body=body.body, campaign_id=campaign_id)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return {"ok": True}


# ------------------------------------------------------------------ exceptions
class ExceptionIn(BaseModel):
    exposure_id: int
    justification: str
    compensating_controls: str | None = None
    expires_at: date
    approver: str | None = None
    asset_scope: list[int] | None = None
    note: str | None = None


class DecisionIn(BaseModel):
    approve: bool
    note: str | None = None


class RevokeIn(BaseModel):
    note: str | None = None


def _exception(e: RiskException, x, v, sv, p) -> dict:
    return {"id": e.id, "status": e.status, "exposure_id": e.exposure_id, "cve_id": v.cve_id,
            "product": f"{p.vendor} {p.product}", "version": sv.version, "assets": x.asset_count,
            "scope": "all affected" if e.asset_scope is None else f"{len(e.asset_scope)} assets",
            "asset_scope": e.asset_scope, "justification": e.justification,
            "compensating_controls": e.compensating_controls, "requested_by": e.requested_by, "approver": e.approver,
            "expires_at": e.expires_at, "decided_by": e.decided_by, "decided_at": e.decided_at,
            "decision_note": e.decision_note, "created_at": e.created_at,
            "days_left": (e.expires_at - date.today()).days}


def _exc_query():
    return (select(RiskException, Exposure, Vulnerability, SoftwareVersion, SoftwareProduct)
            .join(Exposure, Exposure.id == RiskException.exposure_id)
            .join(Vulnerability, Vulnerability.id == Exposure.vulnerability_id)
            .join(SoftwareVersion, SoftwareVersion.id == Exposure.software_version_id)
            .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id))


@router.get("/exceptions")
def exceptions(page: Page = Depends(), status: str | None = None, mine: bool = False,
               exposure_id: int | None = None, vulnerability_id: int | None = None,
               p: Principal = Depends(require("remediation.view")), s: Session = Depends(get_session)):
    q = _exc_query()
    if exposure_id:
        q = q.where(RiskException.exposure_id == exposure_id)
    if vulnerability_id:
        q = q.where(Exposure.vulnerability_id == vulnerability_id)
    if status:
        q = q.where(RiskException.status == status)
    if mine:
        q = q.where((RiskException.approver == p.username) | (RiskException.requested_by == p.username))
    return paginate(s, q.order_by(RiskException.expires_at), page, lambda r: _exception(*r))


@router.post("/exceptions")
def request_exception(body: ExceptionIn, p: Principal = Depends(require("exceptions.request")),
                      s: Session = Depends(get_session)):
    try:
        e = svc.request_exception(s, body.model_dump(), actor=p.username)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return {"id": e.id}


@router.get("/exceptions/{exception_id}")
def exception_detail(exception_id: int, _: Principal = Depends(require("remediation.view")),
                     s: Session = Depends(get_session)):
    r = s.execute(_exc_query().where(RiskException.id == exception_id)).first()
    if r is None:
        raise HTTPException(404, "exception not found")
    decisions = s.scalars(select(ExceptionDecision).where(ExceptionDecision.exception_id == exception_id)
                          .order_by(ExceptionDecision.at)).all()
    return {**_exception(*r), "decisions": [{"action": d.action, "actor": d.actor, "note": d.note, "at": d.at}
                                            for d in decisions]}


@router.post("/exceptions/{exception_id}/decision")
def decide(exception_id: int, body: DecisionIn, p: Principal = Depends(require("exceptions.approve")),
           s: Session = Depends(get_session)):
    try:
        svc.decide_exception(s, exception_id, actor=p.username, approve=body.approve, note=body.note)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return {"ok": True}


@router.post("/exceptions/{exception_id}/revoke")
def revoke(exception_id: int, body: RevokeIn, p: Principal = Depends(require("exceptions.approve")),
           s: Session = Depends(get_session)):
    try:
        svc.revoke_exception(s, exception_id, actor=p.username, note=body.note)
    except svc.RemediationError as exc:
        raise _err(exc) from exc
    s.commit()
    return {"ok": True}


@router.get("/people")
def people(_: Principal = Depends(require("remediation.view")), s: Session = Depends(get_session)):
    """Owners and approvers for pickers."""
    users = s.scalars(select(UserAccount).where(UserAccount.active).order_by(UserAccount.display_name)).all()
    approvers = [u for u in users if "exceptions.approve" in ROLES.get(u.role, {}).get("permissions", set())]
    return {"users": [{"username": u.username, "display_name": u.display_name, "role": u.role} for u in users],
            "approvers": [{"username": u.username, "display_name": u.display_name, "title": u.title} for u in approvers]}
