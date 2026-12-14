"""Software Catalog: unique software identities from the software catalogue and their resolution, footprint and exposure."""
from __future__ import annotations

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app import audit
from app.api.common import Page, csv_response, plain
from app.auth.core import Principal, require
from app.db import get_session
from app.models import (EntityTag, MappingDecision, SoftwareObservation, SoftwareProduct, SoftwareVersion, SwipSyncRun,
                        Tag)

router = APIRouter(prefix="/api", tags=["software"])

TABS = {
    "all": "TRUE",
    "mapped": "o.resolution_status IN ('auto','approved')",
    "unmapped": "o.resolution_status IN ('unmapped','needs_review','pending')",
    "high_risk": "agg.band_rank >= 3",
    "changed": "o.changed_at >= COALESCE((SELECT started_at FROM swip_sync_run WHERE status = 'completed' "
               "ORDER BY id DESC OFFSET 1 LIMIT 1), '-infinity')",
    "new": "o.first_seen >= now() - interval '7 days'",
    "no_known_exposure": "o.resolution_status IN ('auto','approved') AND COALESCE(agg.exposures, 0) = 0",
    "rejected_ignored": "o.resolution_status IN ('rejected','ignored')",
}
SORTS = {"vendor": "vendor_display", "product": "product_display", "version": "o.raw_version", "assets": "o.asset_count",
         "servers": "o.server_count", "workstations": "o.workstation_count", "confidence": "o.resolution_confidence",
         "last_seen": "o.last_seen", "exposures": "agg.exposures", "risk": "agg.max_risk"}

QUERY = """
    SELECT o.id, o.raw_name, o.raw_version, o.publisher, o.platform, o.source_type, o.asset_count, o.server_count,
           o.workstation_count, o.resolution_status, o.resolution_confidence, o.resolution_method, o.first_seen,
           o.last_seen, o.changed_at, o.present,
           p.id AS product_id, p.vendor, p.product, p.cpe_part, p.cpe_vendor, p.cpe_product, sv.version AS canonical_version,
           sv.cpe_update, COALESCE(p.vendor, o.publisher, '') AS vendor_display, COALESCE(p.product, o.raw_name) AS product_display,
           COALESCE(agg.exposures, 0) AS exposures, agg.max_risk, agg.band_rank
    FROM software_observation o
    LEFT JOIN software_version sv ON sv.id = o.software_version_id
    LEFT JOIN software_product p ON p.id = sv.product_id
    LEFT JOIN LATERAL (
        SELECT count(*) FILTER (WHERE x.status = 'open') AS exposures, max(x.risk_score) FILTER (WHERE x.status = 'open') AS max_risk,
               max(CASE x.risk_band WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 END)
                 FILTER (WHERE x.status = 'open') AS band_rank
        FROM exposure x WHERE x.software_version_id = o.software_version_id
          AND o.resolution_status IN ('auto','approved')) agg ON TRUE
    WHERE {where}
"""
RANK_BAND = {4: "critical", 3: "high", 2: "medium", 1: "low"}


def _row(r) -> dict:
    cpe = (f"cpe:2.3:{r.cpe_part}:{r.cpe_vendor}:{r.cpe_product}:{r.canonical_version or '*'}:"
           f"{r.cpe_update or '*'}:*:*:*:*:*:*") if r.cpe_part else None
    return {"id": r.id, "name": r.raw_name, "version": r.raw_version, "publisher": r.publisher, "platform": r.platform,
            "source_type": r.source_type, "assets": r.asset_count, "servers": r.server_count,
            "workstations": r.workstation_count, "status": r.resolution_status, "confidence": r.resolution_confidence,
            "method": r.resolution_method, "first_seen": r.first_seen, "last_seen": r.last_seen,
            "changed_at": r.changed_at, "present": r.present, "product_id": r.product_id, "vendor": r.vendor_display,
            "product": r.product_display, "canonical_version": r.canonical_version, "cpe": cpe,
            "exposures": r.exposures, "max_risk": r.max_risk, "highest_band": RANK_BAND.get(r.band_rank)}


def _where(tab: str, q: str | None, platform: str | None, status: list[str], tag: int | None, params: dict) -> str:
    if tab not in TABS:
        raise HTTPException(400, f"unknown tab {tab!r}")
    w = ["o.present" if tab != "rejected_ignored" else "TRUE", TABS[tab]]
    if q:
        w.append("(o.raw_name ILIKE :q OR o.publisher ILIKE :q OR o.raw_version ILIKE :q OR p.product ILIKE :q "
                 "OR p.vendor ILIKE :q)")
        params["q"] = f"%{q.strip()}%"
    if platform:
        w.append("o.platform = :platform")
        params["platform"] = platform
    if status:
        w.append("o.resolution_status = ANY(:status)")
        params["status"] = status
    if tag:
        w.append("p.id IN (SELECT entity_id FROM entity_tag WHERE entity_type = 'software_product' AND tag_id = :tag)")
        params["tag"] = tag
    return " AND ".join(w)


@router.get("/software")
def catalog(page: Page = Depends(), tab: str = "all", q: str | None = None, platform: str | None = None,
            status: list[str] = Query(default=[]), tag: int | None = None, sort: str = "-assets",
            _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    params: dict = {}
    where = _where(tab, q, platform, status, tag, params)
    key = sort.lstrip("-")
    if key not in SORTS:
        raise HTTPException(400, f"cannot sort by {sort!r}")
    sql = QUERY.format(where=where)
    total = s.scalar(text(f"SELECT count(*) FROM ({sql}) t"), params)
    rows = s.execute(text(f"{sql} ORDER BY {SORTS[key]} {'DESC' if sort.startswith('-') else 'ASC'} NULLS LAST, o.id "
                          "LIMIT :lim OFFSET :off"), params | {"lim": page.page_size, "off": page.offset}).all()
    return {"items": [_row(r) for r in rows], "total": total, "page": page.page, "page_size": page.page_size,
            "pages": (total + page.page_size - 1) // page.page_size if total else 0}


@router.get("/software/summary")
def catalog_summary(_: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    r = s.execute(text("""
        SELECT count(*) AS installed_versions,
               count(*) FILTER (WHERE resolution_status IN ('auto','approved')) AS mapped,
               count(*) FILTER (WHERE resolution_status IN ('unmapped','needs_review','pending')) AS unmapped,
               count(*) FILTER (WHERE resolution_status = 'needs_review') AS needs_review,
               count(DISTINCT COALESCE(sv.product_id::text, o.name_norm || '|' || o.publisher_norm)) AS unique_products,
               count(*) FILTER (WHERE o.first_seen >= now() - interval '7 days') AS new_7d
        FROM software_observation o LEFT JOIN software_version sv ON sv.id = o.software_version_id
             AND o.resolution_status IN ('auto','approved')
        WHERE o.present""")).mappings().one()
    changed = s.scalar(text(f"SELECT count(*) FROM software_observation o WHERE o.present AND {TABS['changed']}"))
    high = s.scalar(text("""SELECT count(DISTINCT sv.product_id) FROM exposure x JOIN software_version sv ON sv.id = x.software_version_id
                            WHERE x.status = 'open' AND x.risk_band IN ('critical','high')"""))
    last = s.execute(select(SwipSyncRun).where(SwipSyncRun.status == "completed").order_by(SwipSyncRun.id.desc()).limit(1)).scalar()
    return {**dict(r), "changed_since_last_sync": changed, "high_risk_products": high,
            "last_sync": None if last is None else {"at": last.finished_at, "kind": last.kind}}


@router.get("/software/export")
def export_catalog(tab: str = "all", q: str | None = None, _: Principal = Depends(require("exposures.view")),
                   s: Session = Depends(get_session)):
    params: dict = {}
    rows = s.execute(text(QUERY.format(where=_where(tab, q, None, [], None, params)) + " ORDER BY o.asset_count DESC"),
                     params).all()
    cols = ["vendor", "product", "name", "version", "publisher", "platform", "assets", "servers", "workstations",
            "status", "confidence", "cpe", "exposures", "highest_band", "last_seen"]
    return csv_response("software-catalog.csv", cols, ([_row(r)[c] for c in cols] for r in rows))


@router.get("/software/{obs_id}")
def software_detail(obs_id: int, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    params = {"id": obs_id}
    r = s.execute(text(QUERY.format(where="o.id = :id")), params).first()
    if r is None:
        raise HTTPException(404, "software not found")
    obs = s.get(SoftwareObservation, obs_id)
    product = s.get(SoftwareProduct, r.product_id) if r.product_id else None
    decisions = s.scalars(select(MappingDecision).where(MappingDecision.observation_id == obs_id)
                          .order_by(MappingDecision.created_at.desc())).all()
    exposures = s.execute(text("""
        SELECT x.id, v.cve_id, v.title, v.severity, v.cvss_score, v.epss, v.kev, x.risk_score, x.risk_band,
               x.match_status, x.first_unaffected_version, x.asset_count
        FROM exposure x JOIN vulnerability v ON v.id = x.vulnerability_id
        WHERE x.software_version_id = :sv AND x.status = 'open' ORDER BY x.risk_score DESC NULLS LAST"""),
                          {"sv": obs.software_version_id or 0}).mappings().all() \
        if obs.resolution_status in ("auto", "approved") else []
    bands: dict[str, int] = {}
    for e in exposures:
        bands[e["risk_band"]] = bands.get(e["risk_band"], 0) + 1
    other_versions = []
    if product:
        other_versions = [{"version": v.version, "id": v.id} for v in s.scalars(
            select(SoftwareVersion).where(SoftwareVersion.product_id == product.id).order_by(SoftwareVersion.version))]
    tags = s.execute(select(Tag).join(EntityTag, EntityTag.tag_id == Tag.id).where(
        EntityTag.entity_type == "software_product", EntityTag.entity_id == (product.id if product else 0))).scalars().all()
    return {**_row(r), "attributes": obs.attributes, "evidence": obs.resolution_evidence,
            "name_norm": obs.name_norm, "publisher_norm": obs.publisher_norm, "swip_software_id": obs.swip_software_id,
            "ignored_until": obs.ignored_until, "resolved_at": obs.resolved_at,
            "product_detail": None if product is None else {
                "id": product.id, "vendor": product.vendor, "product": product.product, "type": product.product_type,
                "description": product.description, "version_scheme": product.version_scheme,
                "cpe": f"{product.cpe_part}:{product.cpe_vendor}:{product.cpe_product}" if product.cpe_part else None},
            "exposures": [{k: plain(v) for k, v in e.items()} for e in exposures], "exposures_by_band": bands,
            "decisions": [{"action": d.action, "actor": d.actor, "notes": d.notes, "at": d.created_at,
                           "version": d.version, "product_id": d.product_id} for d in decisions],
            "other_versions": other_versions, "tags": [{"id": t.id, "name": t.name, "color": t.color} for t in tags]}


@router.get("/software/{obs_id}/assets")
def software_assets(obs_id: int, page: Page = Depends(), _: Principal = Depends(require("exposures.view")),
                    s: Session = Depends(get_session)):
    total = s.scalar(text("SELECT count(*) FROM installation i JOIN asset a ON a.id = i.asset_id "
                          "WHERE i.observation_id = :o AND i.present AND a.present"), {"o": obs_id})
    rows = s.execute(text("""SELECT a.id, a.hostname, a.asset_type, a.os_name, a.business_unit, a.criticality,
                                    i.install_path, i.install_date, i.first_seen, a.swip_last_seen
                             FROM installation i JOIN asset a ON a.id = i.asset_id
                             WHERE i.observation_id = :o AND i.present AND a.present ORDER BY a.hostname
                             LIMIT :lim OFFSET :off"""), {"o": obs_id, "lim": page.page_size, "off": page.offset}).mappings().all()
    return {"items": [{k: plain(v) for k, v in r.items()} for r in rows], "total": total, "page": page.page,
            "page_size": page.page_size, "pages": (total + page.page_size - 1) // page.page_size if total else 0}


@router.get("/products")
def products(q: str | None = None, limit: int = Query(20, le=100), _: Principal = Depends(require("exposures.view")),
             s: Session = Depends(get_session)):
    qry = select(SoftwareProduct).order_by(SoftwareProduct.vendor, SoftwareProduct.product).limit(limit)
    if q:
        term = f"%{q}%"
        qry = qry.where((SoftwareProduct.product.ilike(term)) | (SoftwareProduct.vendor.ilike(term))
                        | (SoftwareProduct.cpe_product.ilike(term)))
    return [{"id": p.id, "vendor": p.vendor, "product": p.product,
             "cpe": f"{p.cpe_part}:{p.cpe_vendor}:{p.cpe_product}" if p.cpe_part else None, "type": p.product_type}
            for p in s.scalars(qry)]


@router.get("/cpe-products")
def cpe_products(q: str, limit: int = Query(20, le=100), _: Principal = Depends(require("exposures.view")),
                 s: Session = Depends(get_session)):
    """Search CPE identities known from the knowledge base (for the mapping editor)."""
    rows = s.execute(text("""SELECT part, vendor, product, cve_count FROM cpe_product
                             WHERE product ILIKE :q OR vendor ILIKE :q ORDER BY cve_count DESC LIMIT :n"""),
                     {"q": f"%{q.strip().replace(' ', '_')}%", "n": limit}).all()
    return [{"cpe": f"{r.part}:{r.vendor}:{r.product}", "part": r.part, "vendor": r.vendor, "product": r.product,
             "known_cves": r.cve_count} for r in rows]


class TagLink(BaseModel):
    tag_id: int


@router.post("/products/{product_id}/tags")
def tag_product(product_id: int, body: TagLink, p: Principal = Depends(require("mapping.review")),
                s: Session = Depends(get_session)):
    if s.get(SoftwareProduct, product_id) is None or s.get(Tag, body.tag_id) is None:
        raise HTTPException(404, "product or tag not found")
    if not s.get(EntityTag, (body.tag_id, "software_product", product_id)):
        s.add(EntityTag(tag_id=body.tag_id, entity_type="software_product", entity_id=product_id))
        audit.record(s, actor=p.username, action="tag.added", entity_type="software_product", entity_id=product_id,
                     after={"tag_id": body.tag_id})
    s.commit()
    return {"ok": True}


@router.delete("/products/{product_id}/tags/{tag_id}")
def untag_product(product_id: int, tag_id: int, p: Principal = Depends(require("mapping.review")),
                  s: Session = Depends(get_session)):
    row = s.get(EntityTag, (tag_id, "software_product", product_id))
    if row:
        s.delete(row)
        audit.record(s, actor=p.username, action="tag.removed", entity_type="software_product", entity_id=product_id,
                     before={"tag_id": tag_id})
    s.commit()
    return {"ok": True}
