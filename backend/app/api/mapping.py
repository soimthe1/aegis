"""Software Mapping Review and applicability reviews: where uncertainty goes to a human."""
from __future__ import annotations

from datetime import datetime, timedelta, timezone

from fastapi import APIRouter, Depends, HTTPException
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit
from app.api.common import Page, paginate, plain
from app.auth.core import Principal, require
from app.db import get_session
from app.matching.engine import Cause, refresh_counts, rematch
from app.models import (ApplicabilityReview, AuditEvent, Exposure, ExposureEvent, MappingDecision, SoftwareMappingRule,
                        SoftwareObservation, SoftwareProduct, SoftwareVersion, Vulnerability)
from app.risk.engine import score_exposures
from app.software import review as R
from app.software.identity import clean_version

router = APIRouter(prefix="/api/mapping", tags=["mapping"])
QUEUE_STATUSES = ("needs_review", "unmapped")


def _now() -> datetime:
    return datetime.now(timezone.utc)


@router.get("/summary")
def summary(_: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    r = s.execute(text("""
        SELECT count(*) FILTER (WHERE resolution_status IN ('needs_review','unmapped')) AS queue,
               count(*) FILTER (WHERE resolution_status = 'needs_review' AND resolution_confidence < 0.80) AS low_confidence,
               count(*) FILTER (WHERE resolution_status = 'unmapped') AS unmapped,
               count(*) FILTER (WHERE resolution_status = 'auto' AND resolved_at >= date_trunc('day', now())) AS auto_today,
               count(*) FILTER (WHERE resolution_status = 'auto') AS auto_total,
               count(*) FILTER (WHERE resolution_status = 'approved') AS approved
        FROM software_observation WHERE present""")).mappings().one()
    rules = s.execute(text("""SELECT count(*) FILTER (WHERE status = 'active') AS active,
                                     count(*) FILTER (WHERE status = 'active' AND source = 'analyst') AS analyst,
                                     count(*) FILTER (WHERE source = 'analyst' AND created_at >= date_trunc('month', now())) AS this_month
                              FROM software_mapping_rule""")).mappings().one()
    apps = s.scalar(text("SELECT count(*) FROM applicability_review WHERE status = 'open'"))
    return {**dict(r), "rules": dict(rules), "applicability_open": apps}


@router.get("/queue")
def queue(page: Page = Depends(), tab: str = "all", q: str | None = None, sort: str = "confidence",
          _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    qry = select(SoftwareObservation).where(SoftwareObservation.present)
    if tab == "low_confidence":
        qry = qry.where(SoftwareObservation.resolution_status == "needs_review")
    elif tab == "unmapped":
        qry = qry.where(SoftwareObservation.resolution_status == "unmapped")
    elif tab == "ignored":
        qry = qry.where(SoftwareObservation.resolution_status.in_(("ignored", "rejected")))
    else:
        qry = qry.where(SoftwareObservation.resolution_status.in_(QUEUE_STATUSES))
    if q:
        term = f"%{q.strip()}%"
        qry = qry.where((SoftwareObservation.raw_name.ilike(term)) | (SoftwareObservation.publisher.ilike(term))
                        | (SoftwareObservation.raw_version.ilike(term)))
    order = {"confidence": SoftwareObservation.resolution_confidence.asc().nulls_first(),
             "-confidence": SoftwareObservation.resolution_confidence.desc().nulls_last(),
             "assets": SoftwareObservation.asset_count.desc(), "name": SoftwareObservation.raw_name.asc()}.get(sort)
    if order is None:
        raise HTTPException(400, "sort must be confidence, -confidence, assets or name")
    qry = qry.order_by(order, SoftwareObservation.asset_count.desc(), SoftwareObservation.id)
    return paginate(s, qry, page, lambda r: {
        "id": r[0].id, "name": r[0].raw_name, "version": r[0].raw_version, "publisher": r[0].publisher,
        "platform": r[0].platform, "status": r[0].resolution_status, "confidence": r[0].resolution_confidence,
        "assets": r[0].asset_count, "first_seen": r[0].first_seen})


@router.get("/items/{obs_id}")
def item(obs_id: int, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    obs = s.get(SoftwareObservation, obs_id)
    if obs is None:
        raise HTTPException(404, "software observation not found")
    cands = R.candidates(s, obs)
    current = None
    if obs.software_version_id:
        sv = s.get(SoftwareVersion, obs.software_version_id)
        p = s.get(SoftwareProduct, sv.product_id)
        current = {"product_id": p.id, "vendor": p.vendor, "product": p.product, "version": sv.version,
                   "update": sv.cpe_update, "cpe": f"{p.cpe_part}:{p.cpe_vendor}:{p.cpe_product}" if p.cpe_part else None}
    suggested = (obs.resolution_evidence or {}).get("suggested_product_id")
    proposal = None
    if current:
        proposal = current
    elif cands:
        c = cands[0]
        proposal = {"product_id": c["product_id"], "vendor": c["vendor"], "product": c["product"],
                    "version": clean_version(obs.raw_version, obs.source_type), "update": "",
                    "cpe": f"{c['part']}:{c['vendor']}:{c['product']}"}
    preview = None
    if proposal and proposal.get("cpe") and proposal.get("version"):
        part, vendor, product = proposal["cpe"].split(":")
        preview = R.preview_matches(s, part=part, vendor=vendor, product=product, version=proposal["version"],
                                    update=proposal.get("update") or "",
                                    platforms=frozenset([obs.platform]) if obs.platform else frozenset())
    decisions = s.scalars(select(MappingDecision).where(MappingDecision.observation_id == obs.id)
                          .order_by(MappingDecision.created_at.desc())).all()
    similar_env = s.execute(select(SoftwareObservation).where(
        SoftwareObservation.id != obs.id, SoftwareObservation.present,
        SoftwareObservation.name_norm.like(f"{(obs.name_norm.split() or [''])[0]}%"))
        .order_by(SoftwareObservation.asset_count.desc()).limit(8)).scalars().all()
    return {
        "id": obs.id, "swip_software_id": obs.swip_software_id, "name": obs.raw_name, "version": obs.raw_version,
        "publisher": obs.publisher, "platform": obs.platform, "source_type": obs.source_type,
        "attributes": obs.attributes, "assets": obs.asset_count, "servers": obs.server_count,
        "workstations": obs.workstation_count, "first_seen": obs.first_seen, "last_seen": obs.last_seen,
        "name_norm": obs.name_norm, "publisher_norm": obs.publisher_norm, "status": obs.resolution_status,
        "confidence": obs.resolution_confidence, "method": obs.resolution_method, "evidence": obs.resolution_evidence,
        "ignored_until": obs.ignored_until, "current": current, "proposal": proposal, "suggested_product_id": suggested,
        "candidates": cands, "preview": preview, "similar_approved": R.similar_approved(s, obs),
        "similar_in_environment": [{"id": o.id, "name": o.raw_name, "version": o.raw_version,
                                    "status": o.resolution_status, "confidence": o.resolution_confidence,
                                    "assets": o.asset_count} for o in similar_env],
        "history": [{"action": d.action, "actor": d.actor, "notes": d.notes, "at": d.created_at, "version": d.version,
                     "product_id": d.product_id, "previous": d.previous} for d in decisions],
    }


class ApproveIn(BaseModel):
    product_id: int | None = None
    cpe: str | None = None
    vendor: str | None = None
    product: str | None = None
    version: str | None = None
    update: str = ""
    notes: str | None = None
    learn_alias: bool = True


class NoteIn(BaseModel):
    notes: str | None = None


class IgnoreIn(BaseModel):
    days: int | None = 30
    notes: str | None = None


def _rematch(svs: set, actor: str) -> dict:
    svs = {x for x in svs if x}
    if not svs:
        return {}
    return rematch(sv_ids=svs, cause=Cause("analyst", actor)).as_dict()


@router.post("/items/{obs_id}/approve")
def approve(obs_id: int, body: ApproveIn, p: Principal = Depends(require("mapping.review")),
            s: Session = Depends(get_session)):
    try:
        old, new = R.approve(s, obs_id, actor=p.username, **body.model_dump())
    except R.ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"ok": True, "software_version_id": new, "matching": _rematch({old, new}, p.username)}


@router.post("/items/{obs_id}/reject")
def reject(obs_id: int, body: NoteIn, p: Principal = Depends(require("mapping.review")), s: Session = Depends(get_session)):
    try:
        old = R.reject(s, obs_id, actor=p.username, notes=body.notes)
    except R.ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"ok": True, "matching": _rematch({old}, p.username)}


@router.post("/items/{obs_id}/ignore")
def ignore(obs_id: int, body: IgnoreIn, p: Principal = Depends(require("mapping.review")), s: Session = Depends(get_session)):
    until = _now() + timedelta(days=body.days) if body.days else None
    try:
        old = R.ignore(s, obs_id, actor=p.username, until=until, notes=body.notes)
    except R.ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"ok": True, "matching": _rematch({old}, p.username)}


@router.post("/items/{obs_id}/reopen")
def reopen(obs_id: int, body: NoteIn, p: Principal = Depends(require("mapping.review")), s: Session = Depends(get_session)):
    try:
        touched = R.reopen(s, obs_id, actor=p.username, notes=body.notes)
    except R.ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"ok": True, "matching": _rematch(touched, p.username)}


@router.post("/items/{obs_id}/notes")
def note(obs_id: int, body: NoteIn, p: Principal = Depends(require("mapping.review")), s: Session = Depends(get_session)):
    try:
        R.add_note(s, obs_id, actor=p.username, notes=body.notes or "")
    except R.ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"ok": True}


class PreviewIn(BaseModel):
    cpe: str
    version: str
    update: str = ""
    platform: str | None = None


@router.post("/preview")
def preview(body: PreviewIn, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    bits = body.cpe.replace("cpe:2.3:", "").split(":")
    if len(bits) < 3:
        raise HTTPException(400, "cpe must be part:vendor:product")
    return R.preview_matches(s, part=bits[0], vendor=bits[1], product=bits[2], version=body.version,
                             update=body.update, platforms=frozenset([body.platform]) if body.platform else frozenset())


# ------------------------------------------------------------------ rules
class RuleIn(BaseModel):
    name: str | None = None
    description: str | None = None
    name_pattern: str
    publisher_pattern: str | None = None
    platform: str | None = None
    version_pattern: str | None = None
    version_source: str = "version"
    version_template: str | None = None
    update_template: str | None = None
    priority: int = 100
    confidence: float = 0.98
    notes: str | None = None
    product_id: int | None = None
    cpe: str | None = None
    vendor: str | None = None
    product: str | None = None
    status: str | None = None


def _rule_out(r: SoftwareMappingRule, p: SoftwareProduct | None) -> dict:
    return {"id": r.id, "name": r.name, "description": r.description, "name_pattern": r.name_pattern,
            "publisher_pattern": r.publisher_pattern, "platform": r.platform, "version_pattern": r.version_pattern,
            "version_source": r.version_source, "version_template": r.version_template,
            "update_template": r.update_template, "priority": r.priority, "confidence": r.confidence,
            "status": r.status, "source": r.source, "hit_count": r.hit_count, "created_by": r.created_by,
            "approved_by": r.approved_by, "created_at": r.created_at, "updated_at": r.updated_at, "notes": r.notes,
            "product_id": r.product_id, "product": None if p is None else f"{p.vendor} {p.product}",
            "cpe": None if p is None or not p.cpe_part else f"{p.cpe_part}:{p.cpe_vendor}:{p.cpe_product}"}


@router.get("/rules")
def rules(source: str | None = None, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    q = select(SoftwareMappingRule, SoftwareProduct).join(SoftwareProduct, SoftwareProduct.id == SoftwareMappingRule.product_id,
                                                         isouter=True)
    if source:
        q = q.where(SoftwareMappingRule.source == source)
    q = q.order_by(SoftwareMappingRule.priority, SoftwareMappingRule.id)
    return [_rule_out(r, p) for r, p in s.execute(q).all()]


@router.post("/rules")
def create_rule(body: RuleIn, p: Principal = Depends(require("mapping.review")), s: Session = Depends(get_session)):
    try:
        rule, touched = R.save_rule(s, body.model_dump(exclude_none=True), actor=p.username)
    except R.ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"id": rule.id, "observations_changed": len(touched), "matching": _rematch(touched, p.username)}


@router.put("/rules/{rule_id}")
def update_rule(rule_id: int, body: RuleIn, p: Principal = Depends(require("mapping.review")),
                s: Session = Depends(get_session)):
    try:
        rule, touched = R.save_rule(s, body.model_dump(exclude_none=True), actor=p.username, rule_id=rule_id)
    except R.ReviewError as exc:
        raise HTTPException(400, str(exc)) from exc
    s.commit()
    return {"id": rule.id, "observations_changed": len(touched), "matching": _rematch(touched, p.username)}


@router.get("/rules/{rule_id}/history")
def rule_history(rule_id: int, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    rows = s.scalars(select(AuditEvent).where(AuditEvent.entity_type == "software_mapping_rule",
                                              AuditEvent.entity_id == str(rule_id)).order_by(AuditEvent.at.desc()))
    return [{"at": e.at, "actor": e.actor, "action": e.action, "before": e.before, "after": e.after} for e in rows]


# ------------------------------------------------------------------ applicability reviews
@router.get("/applicability")
def applicability(page: Page = Depends(), status: str = "open", kind: str | None = None,
                  _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    q = (select(ApplicabilityReview, Vulnerability, SoftwareVersion, SoftwareProduct)
         .join(Vulnerability, Vulnerability.id == ApplicabilityReview.vulnerability_id)
         .join(SoftwareVersion, SoftwareVersion.id == ApplicabilityReview.software_version_id)
         .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id)
         .where(ApplicabilityReview.status == status))
    if kind:
        q = q.where(ApplicabilityReview.kind == kind)
    q = q.order_by(Vulnerability.cvss_score.desc().nulls_last(), ApplicabilityReview.id)
    return paginate(s, q, page, lambda r: {
        "id": r[0].id, "kind": r[0].kind, "status": r[0].status, "detail": r[0].detail, "cve_id": r[1].cve_id,
        "severity": r[1].severity, "cvss": plain(r[1].cvss_score), "kev": r[1].kev, "vuln_status": r[1].vuln_status,
        "product": f"{r[3].vendor} {r[3].product}", "version": r[2].version, "software_version_id": r[2].id,
        "created_at": r[0].created_at, "decided_by": r[0].decided_by, "decision_note": r[0].decision_note})


class DecisionIn(BaseModel):
    note: str


@router.post("/applicability/{review_id}/confirm")
def confirm(review_id: int, body: DecisionIn, p: Principal = Depends(require("mapping.review")),
            s: Session = Depends(get_session)):
    r = s.get(ApplicabilityReview, review_id)
    if r is None or r.status != "open":
        raise HTTPException(400, "only open reviews can be decided")
    if not body.note.strip():
        raise HTTPException(400, "a note explaining the decision is required")
    v = s.get(Vulnerability, r.vulnerability_id)
    x = s.scalar(select(Exposure).where(Exposure.vulnerability_id == r.vulnerability_id,
                                        Exposure.software_version_id == r.software_version_id))
    evidence = {"analyst_confirmed": {"by": p.username, "at": _now().isoformat(), "note": body.note,
                                      "review_kind": r.kind, "review": r.detail},
                "vulnerability": {"cve_id": v.cve_id, "revision_id": v.current_revision_id}}
    if x is None:
        x = Exposure(vulnerability_id=v.id, software_version_id=r.software_version_id, status="open",
                     match_status="analyst_confirmed", confidence=1.0, evidence=evidence,
                     vulnerability_revision_id=v.current_revision_id)
        s.add(x)
        s.flush()
        s.add(ExposureEvent(exposure_id=x.id, event="detected", cause_type="analyst", cause_ref=p.username,
                            details={"review_id": r.id}))
    else:
        x.status, x.match_status, x.resolved_at, x.resolution_reason = "open", "analyst_confirmed", None, None
        x.evidence = {**(x.evidence or {}), **evidence}
        s.add(ExposureEvent(exposure_id=x.id, event="applicability_changed", cause_type="analyst", cause_ref=p.username,
                            details={"review_id": r.id, "after": "analyst_confirmed"}))
    r.status, r.decided_by, r.decided_at, r.decision_note = "confirmed", p.username, _now(), body.note
    audit.record(s, actor=p.username, action="applicability.confirmed", entity_type="applicability_review",
                 entity_id=r.id, after={"cve": v.cve_id, "software_version_id": r.software_version_id}, reason=body.note)
    s.flush()
    refresh_counts(s, [r.software_version_id])
    score_exposures(s, [x.id])
    s.commit()
    return {"ok": True, "exposure_id": x.id}


@router.post("/applicability/{review_id}/dismiss")
def dismiss(review_id: int, body: DecisionIn, p: Principal = Depends(require("mapping.review")),
            s: Session = Depends(get_session)):
    r = s.get(ApplicabilityReview, review_id)
    if r is None or r.status != "open":
        raise HTTPException(400, "only open reviews can be decided")
    if not body.note.strip():
        raise HTTPException(400, "a note explaining the decision is required")
    r.status, r.decided_by, r.decided_at, r.decision_note = "dismissed", p.username, _now(), body.note
    audit.record(s, actor=p.username, action="applicability.dismissed", entity_type="applicability_review",
                 entity_id=r.id, reason=body.note)
    s.commit()
    return {"ok": True}

