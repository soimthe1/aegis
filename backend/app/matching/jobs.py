"""Matching jobs: targeted rematch (stream B, mapping changes) and periodic full reconciliation."""
from __future__ import annotations

import logging
from datetime import datetime, timezone

from app import audit
from app.db import session_scope
from app.jobs.registry import JobContext, handler
from app.matching.engine import Cause, rematch
from app.models import ReconciliationRun

log = logging.getLogger("app.matching")


@handler("rematch")
def run_rematch(ctx: JobContext, payload: dict) -> dict:
    sv_ids = set(payload["sv_ids"]) if payload.get("sv_ids") is not None else None
    vuln_ids = set(payload["vuln_ids"]) if payload.get("vuln_ids") is not None else None
    st = rematch(sv_ids=sv_ids, vuln_ids=vuln_ids,
                 cause=Cause(payload.get("cause_type", "system"), payload.get("cause_ref")))
    return st.as_dict()


@handler("reconciliation")
def run_reconciliation(ctx: JobContext, payload: dict) -> dict:
    """Full catalogue x knowledge base. Any difference it corrects is drift the incremental path missed."""
    with session_scope() as s:
        run = ReconciliationRun(trigger=payload.get("trigger", "schedule"))
        s.add(run)
        s.flush()
        run_id = run.id
    try:
        st = rematch(cause=Cause("reconciliation", str(run_id), collect_drift=True))
    except Exception as exc:
        with session_scope() as s:
            run = s.get(ReconciliationRun, run_id)
            run.status, run.error, run.finished_at = "failed", str(exc)[:2000], datetime.now(timezone.utc)
        raise
    with session_scope() as s:
        run = s.get(ReconciliationRun, run_id)
        run.status, run.finished_at = "completed", datetime.now(timezone.utc)
        run.versions_checked, run.pairs_evaluated = st.versions, st.pairs_evaluated
        run.created, run.resolved, run.changed = st.created + st.reopened, st.resolved, st.changed
        run.reviews_opened, run.drift = st.reviews_opened, st.drift
        audit.record(s, actor=payload.get("actor", "system"), actor_type="system", action="matching.reconciliation",
                     entity_type="reconciliation_run", entity_id=run_id, after=st.as_dict())
    drift = st.created + st.reopened + st.resolved + st.changed
    if drift:
        log.warning("reconciliation corrected drift", extra={"run_id": run_id, "drift": drift})
    return {"run_id": run_id, **st.as_dict()}


@handler("risk_recalculate")
def run_risk_recalculate(ctx: JobContext, payload: dict) -> dict:
    """After a risk model change: rescore every exposure with the active model."""
    from app.risk.engine import recalculate_all
    return recalculate_all()
