"""Audit trail. Every decision, override and setting change goes through `record` in the same
transaction as the change itself, so an audited change cannot exist without its audit row."""
from __future__ import annotations

import json
from datetime import date, datetime
from decimal import Decimal

from sqlalchemy.orm import Session

from app.logging_setup import request_id_var
from app.models import AuditEvent


def _plain(value):
    """JSON-safe copy (dates, decimals, sets)."""
    return json.loads(json.dumps(value, default=lambda v: v.isoformat() if isinstance(v, (date, datetime))
                                 else float(v) if isinstance(v, Decimal) else sorted(v) if isinstance(v, set)
                                 else str(v)))


def record(session: Session, *, actor: str, action: str, entity_type: str | None = None,
           entity_id: str | int | None = None, before: dict | None = None, after: dict | None = None,
           reason: str | None = None, actor_type: str = "user", ip: str | None = None) -> AuditEvent:
    event = AuditEvent(actor=actor, actor_type=actor_type, action=action, entity_type=entity_type,
                       entity_id=None if entity_id is None else str(entity_id),
                       before=_plain(before) if before is not None else None,
                       after=_plain(after) if after is not None else None, reason=reason, ip=ip,
                       request_id=request_id_var.get() or None)
    session.add(event)
    return event


def snapshot(obj, fields: list[str]) -> dict:
    return {f: getattr(obj, f) for f in fields}
