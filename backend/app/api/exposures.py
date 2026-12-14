"""Exposures Explorer: the primary operational object, with filtering, facets, drill-down and export."""
# (no "from __future__ import annotations": FastAPI resolves class-dependency annotations at runtime)

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import case, func, or_, select
from sqlalchemy.orm import Session

from app import audit
from app.api.common import Page, csv_response, order, paginate, plain
from app.auth.core import Principal, require
from app.db import get_session
from app.models import (Asset, Exposure, ExposureEvent, Installation, RemediationTask, RiskException, SavedView,
                        SoftwareObservation, SoftwareProduct, SoftwareVersion, Vulnerability)
from app.risk.engine import explain

router = APIRouter(prefix="/api", tags=["exposures"])


class Filters:
    def __init__(self, status: str = "open", band: list[str] = Query(default=[]), severity: list[str] = Query(default=[]),
                 kev: bool | None = None, cvss_min: float | None = None, cvss_max: float | None = None,
                 epss_min: float | None = None, epss_max: float | None = None, vendor: str | None = None,
                 product: str | None = None, version: str | None = None, asset_type: str | None = None,
                 criticality: list[str] = Query(default=[]), fix_known: bool | None = None,
                 remediation_state: list[str] = Query(default=[]), exception_state: list[str] = Query(default=[]),
                 match_status: list[str] = Query(default=[]), detected_since: datetime | None = None,
                 confidence_min: float | None = None, q: str | None = None, vulnerability_id: int | None = None,
                 software_version_id: int | None = None, product_id: int | None = None, asset_id: int | None = None):
        self.__dict__.update(locals())
        del self.__dict__["self"]


def base_query():
    return (select(Exposure, Vulnerability, SoftwareVersion, SoftwareProduct)
            .join(Vulnerability, Vulnerability.id == Exposure.vulnerability_id)
            .join(SoftwareVersion, SoftwareVersion.id == Exposure.software_version_id)
            .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id))


def apply_filters(q, f: Filters, skip: str | None = None):
    if f.status in ("open", "resolved"):
        q = q.where(Exposure.status == f.status)
    if f.band and skip != "band":
        q = q.where(Exposure.risk_band.in_(f.band))
    if f.severity:
        q = q.where(Vulnerability.severity.in_(f.severity))
    if f.kev is not None:
        q = q.where(Vulnerability.kev.is_(f.kev))
    if f.cvss_min is not None:
        q = q.where(Vulnerability.cvss_score >= f.cvss_min)
    if f.cvss_max is not None:
        q = q.where(Vulnerability.cvss_score <= f.cvss_max)
    if f.epss_min is not None:
        q = q.where(Vulnerability.epss >= f.epss_min)
    if f.epss_max is not None:
        q = q.where(Vulnerability.epss <= f.epss_max)
    if f.vendor:
        q = q.where(SoftwareProduct.vendor.ilike(f"%{f.vendor}%"))
    if f.product:
        q = q.where(SoftwareProduct.product.ilike(f"%{f.product}%"))
    if f.version:
        q = q.where(SoftwareVersion.version == f.version)
    if f.asset_type == "server":
        q = q.where(Exposure.server_count > 0)
    elif f.asset_type == "workstation":
        q = q.where(Exposure.workstation_count > 0)
    if f.criticality:
        q = q.where(Exposure.max_asset_criticality.in_(f.criticality))
    if f.fix_known is not None:
        q = q.where(Exposure.first_unaffected_version.is_not(None) if f.fix_known
                    else Exposure.first_unaffected_version.is_(None))
    if f.remediation_state:
        q = q.where(Exposure.remediation_state.in_(f.remediation_state))
    if f.exception_state:
        q = q.where(Exposure.exception_state.in_(f.exception_state))
    if f.match_status:
        q = q.where(Exposure.match_status.in_(f.match_status))
    if f.detected_since:
        q = q.where(Exposure.first_detected_at >= f.detected_since)
    if f.confidence_min is not None:
        q = q.where(Exposure.confidence >= f.confidence_min)
    if f.vulnerability_id:
        q = q.where(Exposure.vulnerability_id == f.vulnerability_id)
    if f.software_version_id:
        q = q.where(Exposure.software_version_id == f.software_version_id)
    if f.product_id:
        q = q.where(SoftwareVersion.product_id == f.product_id)
    if f.asset_id:
        q = q.where(Exposure.software_version_id.in_(
            select(SoftwareObservation.software_version_id).join(Installation, Installation.observation_id ==
                                                                  SoftwareObservation.id)
            .where(Installation.asset_id == f.asset_id, Installation.present,
                   SoftwareObservation.resolution_status.in_(("auto", "approved")))))
    if f.q:
        term = f"%{f.q.strip()}%"
        q = q.where(or_(Vulnerability.cve_id.ilike(term), SoftwareProduct.product.ilike(term),
                        SoftwareProduct.vendor.ilike(term), Vulnerability.title.ilike(term)))
    return q


SORT = {"risk": Exposure.risk_score, "cvss": Vulnerability.cvss_score, "epss": Vulnerability.epss,
        "assets": Exposure.asset_count, "servers": Exposure.server_count, "workstations": Exposure.workstation_count,
        "cve": Vulnerability.cve_id, "product": SoftwareProduct.product, "detected": Exposure.first_detected_at,
        "kev": Vulnerability.kev, "severity": case({"critical": 4, "high": 3, "medium": 2, "low": 1},
                                                    value=Vulnerability.severity, else_=0),
        "confidence": Exposure.confidence}


def row(r) -> dict:
    x, v, sv, p = r
    return {"id": x.id, "status": x.status, "cve_id": v.cve_id, "vulnerability_id": v.id, "title": v.title,
            "description": (v.description or "")[:240], "vendor": p.vendor, "product": p.product,
            "product_id": p.id, "version": sv.version, "software_version_id": sv.id,
            "risk_score": x.risk_score, "risk_band": x.risk_band, "severity": v.severity,
            "cvss": plain(v.cvss_score), "cvss_version": v.cvss_version, "epss": v.epss,
            "epss_percentile": v.epss_percentile, "kev": v.kev, "assets": x.asset_count, "servers": x.server_count,
            "workstations": x.workstation_count, "max_criticality": x.max_asset_criticality,
            "match_status": x.match_status, "confidence": x.confidence, "fixed_version": x.first_unaffected_version,
            "exception_state": x.exception_state, "remediation_state": x.remediation_state,
            "first_detected_at": x.first_detected_at, "resolved_at": x.resolved_at,
            "resolution_reason": x.resolution_reason}


@router.get("/exposures")
def list_exposures(f: Filters = Depends(), page: Page = Depends(), sort: str | None = None,
                   _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    q = order(apply_filters(base_query(), f), sort, SORT, "-risk")
    out = paginate(s, q.order_by(Exposure.id), page, row)
    facet_q = apply_filters(select(Exposure.risk_band, func.count()).select_from(Exposure)
                            .join(Vulnerability, Vulnerability.id == Exposure.vulnerability_id)
                            .join(SoftwareVersion, SoftwareVersion.id == Exposure.software_version_id)
                            .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id), f, skip="band")
    out["facets"] = {"band": dict(s.execute(facet_q.group_by(Exposure.risk_band)).all())}
    return out


@router.get("/exposures/summary")
def exposure_summary(_: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    from app.reports import analytics as A
    c = A.counts(s)
    return {"total": c["open"], "critical": c["critical"], "kev_vulnerabilities": c["kev_vulnerabilities"],
            "kev_exposures": c["kev_exposures"], "high_epss": c["high_epss"], "fix_known": c["fix_known"],
            "conditional": c["conditional"], "excepted": c["excepted"]}


@router.get("/exposures/export")
def export_exposures(f: Filters = Depends(), sort: str | None = None, p: Principal = Depends(require("exposures.view")),
                     s: Session = Depends(get_session)):
    q = order(apply_filters(base_query(), f), sort, SORT, "-risk").limit(100_000)
    rows = [row(r) for r in s.execute(q).all()]
    audit.record(s, actor=p.username, action="exposures.exported", after={"rows": len(rows)})
    s.commit()
    cols = ["cve_id", "vendor", "product", "version", "risk_band", "risk_score", "severity", "cvss", "epss", "kev",
            "assets", "servers", "workstations", "match_status", "confidence", "fixed_version", "exception_state",
            "remediation_state", "first_detected_at", "status"]
    return csv_response("exposures.csv", cols, ([r[c] for c in cols] for r in rows))


@router.get("/exposures/{exposure_id}")
def exposure_detail(exposure_id: int, _: Principal = Depends(require("exposures.view")),
                    s: Session = Depends(get_session)):
    r = s.execute(base_query().where(Exposure.id == exposure_id)).first()
    if r is None:
        raise HTTPException(404, "exposure not found")
    x, v, sv, p = r
    events = s.scalars(select(ExposureEvent).where(ExposureEvent.exposure_id == x.id)
                       .order_by(ExposureEvent.at.desc()).limit(100)).all()
    tasks = s.scalars(select(RemediationTask).where(RemediationTask.exposure_id == x.id)).all()
    excs = s.scalars(select(RiskException).where(RiskException.exposure_id == x.id)
                     .order_by(RiskException.created_at.desc())).all()
    return {**row(r), "description": v.description, "evidence": x.evidence, "product_cpe": f"{p.cpe_part}:{p.cpe_vendor}:{p.cpe_product}",
            "vulnerability_revision_id": x.vulnerability_revision_id, "risk": explain(s, x),
            "events": [{"event": e.event, "at": e.at, "cause_type": e.cause_type, "cause_ref": e.cause_ref,
                        "details": e.details} for e in events],
            "tasks": [{"id": t.id, "title": t.title, "status": t.status, "owner": t.owner, "due_date": t.due_date,
                       "priority": t.priority} for t in tasks],
            "exceptions": [{"id": e.id, "status": e.status, "expires_at": e.expires_at, "requested_by": e.requested_by,
                            "scope": "all" if e.asset_scope is None else len(e.asset_scope)} for e in excs],
            "kev": v.kev, "epss_date": v.epss_date}


@router.get("/exposures/{exposure_id}/assets")
def exposure_assets(exposure_id: int, page: Page = Depends(), q: str | None = None, asset_type: str | None = None,
                    _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    x = s.get(Exposure, exposure_id)
    if x is None:
        raise HTTPException(404, "exposure not found")
    excepted: set[int] = set()
    all_excepted = False
    for e in s.scalars(select(RiskException).where(RiskException.exposure_id == x.id, RiskException.status == "approved")):
        if e.asset_scope is None:
            all_excepted = True
        else:
            excepted |= set(e.asset_scope)
    qry = (select(Asset, SoftwareObservation, Installation)
           .join(Installation, Installation.asset_id == Asset.id)
           .join(SoftwareObservation, SoftwareObservation.id == Installation.observation_id)
           .where(SoftwareObservation.software_version_id == x.software_version_id, Installation.present, Asset.present,
                  SoftwareObservation.resolution_status.in_(("auto", "approved"))))
    if q:
        qry = qry.where(or_(Asset.hostname.ilike(f"%{q}%"), Asset.business_unit.ilike(f"%{q}%")))
    if asset_type:
        qry = qry.where(Asset.asset_type == asset_type)
    qry = qry.order_by(case({"critical": 0, "high": 1, "medium": 2, "low": 3}, value=Asset.criticality, else_=4),
                       Asset.hostname)
    return paginate(s, qry, page, lambda r: {
        "asset_id": r[0].id, "hostname": r[0].hostname, "asset_type": r[0].asset_type, "os": r[0].os_name,
        "business_unit": r[0].business_unit, "criticality": r[0].criticality, "environment": r[0].environment,
        "internet_facing": r[0].internet_facing, "observed_name": r[1].raw_name, "observed_version": r[1].raw_version,
        "install_path": r[2].install_path, "last_seen": r[0].swip_last_seen,
        "excepted": all_excepted or r[0].id in excepted})


# ------------------------------------------------------------------ saved views (any page)
class ViewIn(BaseModel):
    page: str
    name: str
    filters: dict = {}
    shared: bool = False


@router.get("/views")
def list_views(page: str, p: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    rows = s.scalars(select(SavedView).where(SavedView.page == page, or_(SavedView.owner == p.username,
                                                                         SavedView.shared)).order_by(SavedView.name))
    return [{"id": v.id, "name": v.name, "filters": v.filters, "shared": v.shared, "owner": v.owner,
             "mine": v.owner == p.username} for v in rows]


@router.post("/views")
def save_view(body: ViewIn, p: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    if not body.name.strip():
        raise HTTPException(400, "view name is required")
    v = SavedView(owner=p.username, page=body.page[:32], name=body.name.strip()[:128], filters=body.filters,
                  shared=body.shared and p.can("reports.manage"))
    s.add(v)
    s.commit()
    return {"id": v.id}


@router.delete("/views/{view_id}")
def delete_view(view_id: int, p: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    v = s.get(SavedView, view_id)
    if v is None or (v.owner != p.username and not p.can("admin.manage")):
        raise HTTPException(404, "view not found")
    s.delete(v)
    s.commit()
    return {"ok": True}

