"""Report generation jobs and schedules. Files land in reports.output_dir; e-mail delivery only when
SMTP is configured (the air-gapped network may have none)."""
from __future__ import annotations

import logging
import smtplib
from calendar import monthrange
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

from sqlalchemy.orm import Session

from app.config import settings
from app.db import session_scope
from app.jobs import queue
from app.jobs.registry import JobContext, handler
from app.models import ReportRun, ReportSchedule
from app.reports.render import FORMATS, render
from app.reports.templates import TEMPLATES

log = logging.getLogger("app.reports")


def _now() -> datetime:
    return datetime.now(timezone.utc)


def queue_report(s: Session, template: str, fmt: str, params: dict, *, requested_by: str,
                 schedule_id: int | None = None) -> ReportRun:
    if template not in TEMPLATES:
        raise ValueError(f"unknown report template {template!r}")
    if fmt not in FORMATS:
        raise ValueError(f"format must be one of {FORMATS}")
    run = ReportRun(template=template, format=fmt, params=params or {}, requested_by=requested_by,
                    schedule_id=schedule_id)
    s.add(run)
    s.flush()
    queue.enqueue(s, "report_generate", {"run_id": run.id}, priority=70, idempotency_key=f"report:{run.id}",
                  created_by=requested_by)
    return run


def next_run(sch: ReportSchedule, after: datetime) -> datetime:
    base = after.replace(minute=0, second=0, microsecond=0)
    candidate = base.replace(hour=sch.hour_utc)
    if sch.cadence == "daily":
        return candidate if candidate > after else candidate + timedelta(days=1)
    if sch.cadence == "weekly":
        wd = sch.weekday or 0
        days = (wd - candidate.weekday()) % 7
        candidate = candidate + timedelta(days=days)
        return candidate if candidate > after else candidate + timedelta(days=7)
    day = min(sch.day_of_month or 1, 28)
    candidate = candidate.replace(day=day)
    if candidate <= after:
        month = candidate.month % 12 + 1
        year = candidate.year + (candidate.month == 12)
        candidate = candidate.replace(year=year, month=month, day=min(day, monthrange(year, month)[1]))
    return candidate


@handler("report_generate")
def generate(ctx: JobContext, payload: dict) -> dict:
    run_id = int(payload["run_id"])
    with session_scope() as s:
        run = s.get(ReportRun, run_id)
        run.status = "running"
        template, fmt, params = run.template, run.format, run.params
    try:
        with session_scope() as s:
            doc = TEMPLATES[template][2](s, params)
        stamp = _now().strftime("%Y%m%d-%H%M%S")
        path = settings.path(settings.reports.output_dir) / f"{template}-{stamp}-{run_id}.{fmt}"
        render(doc, fmt, path)
    except Exception as exc:
        with session_scope() as s:
            run = s.get(ReportRun, run_id)
            run.status, run.error, run.finished_at = "failed", f"{type(exc).__name__}: {exc}"[:2000], _now()
        raise
    delivery = {}
    with session_scope() as s:
        run = s.get(ReportRun, run_id)
        sch = s.get(ReportSchedule, run.schedule_id) if run.schedule_id else None
        if sch and sch.recipients:
            delivery = _email(path, sch.recipients, TEMPLATES[template][0])
        run.status, run.file_path, run.file_size, run.finished_at = "completed", str(path), path.stat().st_size, _now()
        run.delivery = delivery
    log.info("report generated", extra={"run_id": run_id, "template": template, "format": fmt})
    return {"file": str(path), "delivery": delivery}


def _email(path, recipients: list[str], title: str) -> dict:
    cfg = settings.alerts.smtp
    if not cfg.enabled:
        return {"email": "skipped: SMTP not configured (alerts.smtp.enabled is false); file kept in reports folder"}
    try:
        msg = EmailMessage()
        msg["Subject"], msg["From"], msg["To"] = title, cfg.sender, ", ".join(recipients)
        msg.set_content(f"{title} attached.")
        msg.add_attachment(path.read_bytes(), maintype="application", subtype="octet-stream", filename=path.name)
        with smtplib.SMTP(cfg.host, cfg.port, timeout=30) as smtp:
            if cfg.starttls:
                smtp.starttls()
            if cfg.username:
                smtp.login(cfg.username, settings.secret(cfg.password_env))
            smtp.send_message(msg)
        return {"email": "sent", "recipients": recipients}
    except (OSError, smtplib.SMTPException) as exc:
        return {"email": f"failed: {type(exc).__name__}"}
