"""Reports & Analytics: trends, SLA, report templates, generation, downloads and schedules."""
from __future__ import annotations

from pathlib import Path

from fastapi import APIRouter, Depends, HTTPException, Query
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit
from app.auth.core import Principal, require
from app.config import settings
from app.db import get_session
from app.models import ReportRun, ReportSchedule
from app.reports import analytics as A
from app.reports.jobs import next_run, queue_report
from app.reports.render import FORMATS
from app.reports.templates import TEMPLATES

router = APIRouter(prefix="/api/reports", tags=["reports"])


@router.get("/analytics")
def analytics(days: int = Query(30, ge=7, le=365), _: Principal = Depends(require("reports.view")),
              s: Session = Depends(get_session)):
    trend = A.trend(s, days)
    move = A.movement(s, days)
    c = A.counts(s)
    sla = A.sla_performance(s)
    measured = [r for r in sla if r["percent"] is not None]
    on_time = sum(r["on_time"] for r in measured)
    total = sum(r["resolved"] + r["overdue"] for r in measured)
    ttr = s.execute(text("""
        SELECT CASE WHEN d <= 7 THEN '<=7' WHEN d <= 30 THEN '8-30' WHEN d <= 90 THEN '31-90' ELSE '>90' END AS bucket,
               count(*) FROM (SELECT extract(epoch FROM resolved_at - first_detected_at) / 86400 AS d FROM exposure
                              WHERE status = 'resolved' AND resolved_at >= now() - make_interval(days => :n)
                                AND resolution_reason IN ('software_not_present','no_longer_applicable')) q GROUP BY 1"""),
                    {"n": days}).all()
    got = dict(ttr)
    return {
        "days": days,
        "kpis": {"open": c["open"], "new": sum(m["new"] for m in move), "remediated": sum(m["resolved"] for m in move),
                 "mttr": A.mttr(s, days), "kev_vulnerabilities": c["kev_vulnerabilities"],
                 "sla_compliance_percent": round(100 * on_time / total, 1) if total else None},
        "trend": trend, "movement": move, "asset_types": A.asset_type_distribution(s),
        "top_products": A.top_products(s, 10), "sla": sla, "aging": A.aging(s),
        "time_to_remediate": [{"bucket": b, "count": got.get(b, 0)} for b in ("<=7", "8-30", "31-90", ">90")],
        "mapping_quality": A.mapping_quality(s),
    }


@router.get("/templates")
def templates(_: Principal = Depends(require("reports.view"))):
    return [{"key": k, "name": v[0], "description": v[1], "formats": list(FORMATS)} for k, v in TEMPLATES.items()]


class GenerateIn(BaseModel):
    template: str
    format: str = "pdf"
    params: dict = {}


@router.post("/generate")
def generate(body: GenerateIn, p: Principal = Depends(require("reports.manage")), s: Session = Depends(get_session)):
    try:
        run = queue_report(s, body.template, body.format, body.params, requested_by=p.username)
    except ValueError as exc:
        raise HTTPException(400, str(exc)) from exc
    audit.record(s, actor=p.username, action="report.requested", entity_type="report_run", entity_id=run.id,
                 after={"template": body.template, "format": body.format})
    s.commit()
    return {"run_id": run.id}


def _run(r: ReportRun) -> dict:
    return {"id": r.id, "template": r.template, "name": TEMPLATES.get(r.template, (r.template,))[0], "format": r.format,
            "status": r.status, "requested_by": r.requested_by, "created_at": r.created_at, "finished_at": r.finished_at,
            "size": r.file_size, "error": r.error, "schedule_id": r.schedule_id, "delivery": r.delivery}


@router.get("/runs")
def runs(limit: int = Query(50, le=500), _: Principal = Depends(require("reports.view")),
         s: Session = Depends(get_session)):
    return [_run(r) for r in s.scalars(select(ReportRun).order_by(ReportRun.id.desc()).limit(limit))]


@router.get("/runs/{run_id}")
def run_detail(run_id: int, _: Principal = Depends(require("reports.view")), s: Session = Depends(get_session)):
    r = s.get(ReportRun, run_id)
    if r is None:
        raise HTTPException(404, "report run not found")
    return _run(r)


@router.get("/runs/{run_id}/download")
def download(run_id: int, p: Principal = Depends(require("reports.view")), s: Session = Depends(get_session)):
    r = s.get(ReportRun, run_id)
    if r is None or r.status != "completed" or not r.file_path:
        raise HTTPException(404, "report file not available")
    path = Path(r.file_path).resolve()
    root = settings.path(settings.reports.output_dir).resolve()
    if root not in path.parents or not path.is_file():
        raise HTTPException(404, "report file not available (removed by retention?)")
    audit.record(s, actor=p.username, action="report.downloaded", entity_type="report_run", entity_id=r.id)
    s.commit()
    media = {"pdf": "application/pdf", "csv": "text/csv",
             "xlsx": "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"}[r.format]
    return FileResponse(path, media_type=media, filename=path.name)


class ScheduleIn(BaseModel):
    name: str
    template: str
    format: str = "pdf"
    cadence: str = "weekly"
    weekday: int | None = 0
    day_of_month: int | None = 1
    hour_utc: int = 6
    recipients: list[str] = []
    enabled: bool = True


def _schedule(x: ReportSchedule) -> dict:
    return {"id": x.id, "name": x.name, "template": x.template, "format": x.format, "cadence": x.cadence,
            "weekday": x.weekday, "day_of_month": x.day_of_month, "hour_utc": x.hour_utc, "recipients": x.recipients,
            "enabled": x.enabled, "next_run_at": x.next_run_at, "last_run_at": x.last_run_at,
            "smtp_configured": settings.alerts.smtp.enabled}


def _validate(body: ScheduleIn):
    if body.template not in TEMPLATES or body.format not in FORMATS:
        raise HTTPException(400, "unknown template or format")
    if body.cadence not in ("daily", "weekly", "monthly") or not 0 <= body.hour_utc <= 23:
        raise HTTPException(400, "cadence must be daily, weekly or monthly; hour_utc 0-23")


@router.get("/schedules")
def schedules(_: Principal = Depends(require("reports.view")), s: Session = Depends(get_session)):
    return [_schedule(x) for x in s.scalars(select(ReportSchedule).order_by(ReportSchedule.name))]


@router.post("/schedules")
def create_schedule(body: ScheduleIn, p: Principal = Depends(require("reports.manage")),
                    s: Session = Depends(get_session)):
    _validate(body)
    from datetime import datetime, timezone
    x = ReportSchedule(created_by=p.username, **body.model_dump())
    x.next_run_at = next_run(x, datetime.now(timezone.utc))
    s.add(x)
    s.flush()
    audit.record(s, actor=p.username, action="report_schedule.created", entity_type="report_schedule", entity_id=x.id,
                 after=body.model_dump())
    s.commit()
    return _schedule(x)


@router.put("/schedules/{schedule_id}")
def update_schedule(schedule_id: int, body: ScheduleIn, p: Principal = Depends(require("reports.manage")),
                    s: Session = Depends(get_session)):
    _validate(body)
    x = s.get(ReportSchedule, schedule_id)
    if x is None:
        raise HTTPException(404, "schedule not found")
    before = _schedule(x)
    for k, v in body.model_dump().items():
        setattr(x, k, v)
    from datetime import datetime, timezone
    x.next_run_at = next_run(x, datetime.now(timezone.utc))
    audit.record(s, actor=p.username, action="report_schedule.updated", entity_type="report_schedule", entity_id=x.id,
                 before=before, after=body.model_dump())
    s.commit()
    return _schedule(x)


@router.delete("/schedules/{schedule_id}")
def delete_schedule(schedule_id: int, p: Principal = Depends(require("reports.manage")),
                    s: Session = Depends(get_session)):
    x = s.get(ReportSchedule, schedule_id)
    if x is None:
        raise HTTPException(404, "schedule not found")
    audit.record(s, actor=p.username, action="report_schedule.deleted", entity_type="report_schedule", entity_id=x.id,
                 before=_schedule(x))
    s.delete(x)
    s.commit()
    return {"ok": True}
