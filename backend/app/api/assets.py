"""Affected Assets: servers and workstations (from the software catalogue) with their exposure context."""
from __future__ import annotations

from fastapi import APIRouter, Depends, File, HTTPException, Query, UploadFile
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.api.common import Page, csv_response, plain
from app.auth.core import Principal, require
from app.db import get_session
from app.models import Asset, AssetService

router = APIRouter(prefix="/api/assets", tags=["assets"])

BAND_RANK = "CASE x.risk_band WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END"
SORTS = {"hostname": "a.hostname", "type": "a.asset_type", "os": "a.os_name", "business_unit": "a.business_unit",
         "criticality": "CASE a.criticality WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 "
                        "WHEN 'low' THEN 1 ELSE 0 END",
         "exposures": "exposures", "risk": "max_risk", "last_seen": "a.swip_last_seen"}


def _where(asset_type, criticality, environment, os_family, business_unit, band, q, exposed, internet_facing,
           params: dict) -> str:
    w = ["a.present"]
    if asset_type:
        w.append("a.asset_type = :asset_type")
        params["asset_type"] = asset_type
    if criticality:
        if "unknown" in criticality:
            w.append("(a.criticality = ANY(:crit) OR a.criticality IS NULL)")
        else:
            w.append("a.criticality = ANY(:crit)")
        params["crit"] = criticality
    if environment:
        w.append("a.environment = :env")
        params["env"] = environment
    if os_family:
        w.append("a.os_family = :osf")
        params["osf"] = os_family
    if business_unit:
        w.append("a.business_unit = :bu")
        params["bu"] = business_unit
    if q:
        w.append("(a.hostname ILIKE :q OR a.fqdn ILIKE :q OR a.owner ILIKE :q OR array_to_string(a.ip_addresses, ' ') ILIKE :q)")
        params["q"] = f"%{q.strip()}%"
    if internet_facing is not None:
        w.append("a.internet_facing IS " + ("TRUE" if internet_facing else "FALSE"))
    having = []
    if band:
        having.append("max(svx.band_rank) = :band_rank")
        params["band_rank"] = {"critical": 4, "high": 3, "medium": 2, "low": 1}.get(band, 0)
    if exposed is True:
        having.append("COALESCE(sum(svx.exposures), 0) > 0")
    elif exposed is False:
        having.append("COALESCE(sum(svx.exposures), 0) = 0")
    return " AND ".join(w), (" HAVING " + " AND ".join(having)) if having else ""


# Exposure facts are aggregated per software version first (tens of rows) and attached to assets through
# their installations - never a join of every exposure with every installation.
QUERY = """
    WITH svx AS (
        SELECT software_version_id, count(*) AS exposures, max(risk_score) AS max_risk,
               max({band}) AS band_rank, count(*) FILTER (WHERE first_unaffected_version IS NOT NULL) AS fix_known
        FROM exposure x WHERE x.status = 'open' GROUP BY software_version_id)
    SELECT a.id, a.hostname, a.asset_type, a.os_name, a.os_version, a.business_unit, a.criticality, a.environment,
           a.internet_facing, a.swip_last_seen, a.owner, a.ip_addresses,
           COALESCE(sum(svx.exposures), 0) AS exposures, max(svx.max_risk) AS max_risk, max(svx.band_rank) AS band_rank,
           COALESCE(sum(svx.fix_known), 0) AS fix_known
    FROM asset a
    LEFT JOIN installation i ON i.asset_id = a.id AND i.present
    LEFT JOIN software_observation o ON o.id = i.observation_id AND o.resolution_status IN ('auto','approved')
    LEFT JOIN svx ON svx.software_version_id = o.software_version_id
    WHERE {where}
    GROUP BY a.id {having}
"""
RANK_BAND = {4: "critical", 3: "high", 2: "medium", 1: "low"}


def _row(r) -> dict:
    return {"id": r.id, "hostname": r.hostname, "asset_type": r.asset_type, "os": r.os_name, "os_version": r.os_version,
            "business_unit": r.business_unit, "criticality": r.criticality, "environment": r.environment,
            "internet_facing": r.internet_facing, "last_seen": r.swip_last_seen, "owner": r.owner,
            "ip_addresses": r.ip_addresses, "exposures": r.exposures, "max_risk": r.max_risk,
            "highest_band": RANK_BAND.get(r.band_rank), "fix_known_exposures": r.fix_known}


@router.get("")
def list_assets(page: Page = Depends(), asset_type: str | None = None, criticality: list[str] = Query(default=[]),
                environment: str | None = None, os_family: str | None = None, business_unit: str | None = None,
                band: str | None = None, q: str | None = None, exposed: bool | None = None,
                internet_facing: bool | None = None, sort: str = "-risk",
                _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    params: dict = {}
    where, having = _where(asset_type, criticality, environment, os_family, business_unit, band, q, exposed,
                           internet_facing, params)
    key = sort.lstrip("-")
    if key not in SORTS:
        raise HTTPException(400, f"cannot sort by {sort!r}")
    sql = QUERY.format(band=BAND_RANK, where=where, having=having)
    total = s.scalar(text(f"SELECT count(*) FROM ({sql}) t"), params)
    rows = s.execute(text(f"{sql} ORDER BY {SORTS[key]} {'DESC' if sort.startswith('-') else 'ASC'} NULLS LAST, a.hostname "
                          "LIMIT :lim OFFSET :off"), params | {"lim": page.page_size, "off": page.offset}).all()
    return {"items": [_row(r) for r in rows], "total": total, "page": page.page, "page_size": page.page_size,
            "pages": (total + page.page_size - 1) // page.page_size if total else 0}


@router.get("/facets")
def asset_facets(_: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    def col(c):
        return [r[0] for r in s.execute(text(f"SELECT DISTINCT {c} FROM asset WHERE present AND {c} IS NOT NULL ORDER BY 1"))]
    return {"environment": col("environment"), "os_family": col("os_family"), "business_unit": col("business_unit")}


@router.get("/summary")
def asset_summary(_: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    from app.reports import analytics as A
    c = A.counts(s)["assets"]
    inv = A.counts(s)["inventory"]
    return {"affected_servers": c["servers"], "affected_workstations": c["workstations"],
            "business_critical_affected": c["business_critical"], "internet_facing_affected": c["internet_facing"],
            "internet_facing_known": c["internet_facing_known"], "with_fix_known": c["with_fix_known"],
            "affected_total": c["affected"], "inventory": inv}


@router.get("/export")
def export_assets(asset_type: str | None = None, criticality: list[str] = Query(default=[]),
                  environment: str | None = None, os_family: str | None = None, business_unit: str | None = None,
                  band: str | None = None, q: str | None = None, exposed: bool | None = None,
                  internet_facing: bool | None = None, _: Principal = Depends(require("exposures.view")),
                  s: Session = Depends(get_session)):
    """Same filters as the list."""
    params: dict = {}
    where, having = _where(asset_type, criticality, environment, os_family, business_unit, band, q, exposed,
                           internet_facing, params)
    rows = s.execute(text(QUERY.format(band=BAND_RANK, where=where, having=having) + " ORDER BY a.hostname"), params).all()
    cols = ["hostname", "asset_type", "os", "business_unit", "criticality", "environment", "exposures", "highest_band",
            "max_risk", "fix_known_exposures", "last_seen"]
    return csv_response("assets.csv", cols, ([_row(r)[c] for c in cols] for r in rows))


@router.get("/{asset_id}")
def asset_detail(asset_id: int, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    a = s.get(Asset, asset_id)
    if a is None:
        raise HTTPException(404, "asset not found")
    services = s.query(AssetService).filter(AssetService.asset_id == a.id).order_by(AssetService.name).all()
    software = s.execute(text("""
        SELECT o.id, o.raw_name, o.raw_version, o.publisher, o.resolution_status, o.resolution_confidence,
               p.vendor, p.product, sv.version, i.install_path, i.first_seen,
               count(x.id) FILTER (WHERE x.status = 'open') AS exposures,
               max(x.risk_score) FILTER (WHERE x.status = 'open') AS max_risk,
               max(CASE x.risk_band WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 END)
                 FILTER (WHERE x.status = 'open') AS band_rank
        FROM installation i JOIN software_observation o ON o.id = i.observation_id
        LEFT JOIN software_version sv ON sv.id = o.software_version_id AND o.resolution_status IN ('auto','approved')
        LEFT JOIN software_product p ON p.id = sv.product_id
        LEFT JOIN exposure x ON x.software_version_id = sv.id
        WHERE i.asset_id = :a AND i.present
        GROUP BY o.id, p.id, sv.id, i.id ORDER BY exposures DESC, o.raw_name"""), {"a": a.id}).mappings().all()
    bands = dict(s.execute(text("""
        SELECT x.risk_band, count(DISTINCT x.id) FROM installation i
        JOIN software_observation o ON o.id = i.observation_id AND o.resolution_status IN ('auto','approved')
        JOIN exposure x ON x.software_version_id = o.software_version_id AND x.status = 'open'
        WHERE i.asset_id = :a AND i.present GROUP BY 1"""), {"a": a.id}).all())
    return {
        "id": a.id, "swip_asset_id": a.swip_asset_id, "hostname": a.hostname, "fqdn": a.fqdn, "asset_type": a.asset_type,
        "os": a.os_name, "os_version": a.os_version, "os_family": a.os_family, "ip_addresses": a.ip_addresses,
        "environment": a.environment, "business_unit": a.business_unit, "criticality": a.criticality, "owner": a.owner,
        "internet_facing": a.internet_facing, "location": a.location, "last_seen": a.swip_last_seen,
        "synced_at": a.synced_at, "present": a.present,
        "services": [{"name": x.name, "display_name": x.display_name, "state": x.state, "start_mode": x.start_mode}
                     for x in services],
        "services_known": bool((a.attributes or {}).get("services_reported")),
        "running_services": sum(1 for x in services if (x.state or "").lower() == "running"),
        "software": [{**{k: plain(v) for k, v in r.items() if k != "band_rank"},
                      "highest_band": RANK_BAND.get(r["band_rank"])} for r in software],
        "exposures_by_band": bands,
    }


@router.post("/inventory/upload")
async def upload_inventory(file: UploadFile = File(...), p: Principal = Depends(require("bundles.import")),
                           s: Session = Depends(get_session)):
    """CSV inventory snapshot: validated now, applied by the worker (inventory_scan job)."""
    from pathlib import Path

    from app.config import settings
    from app.jobs import queue
    from app.inventory.files import CsvInventory, _dirs
    from app.inventory.sync import InventoryError
    cfg = settings.inventory_files
    if not cfg.enabled:
        raise HTTPException(409, "inventory_files.enabled is false")
    name = Path(file.filename or "inventory.csv").name
    if not name.lower().endswith(".csv"):
        raise HTTPException(400, "only .csv inventory files are accepted")
    data = await file.read(cfg.upload_max_mb * 1024 * 1024 + 1)
    if len(data) > cfg.upload_max_mb * 1024 * 1024:
        raise HTTPException(413, f"file exceeds inventory_files.upload_max_mb ({cfg.upload_max_mb} MB)")
    intake = _dirs()[0]
    tmp = intake / f".{name}.part"                   # not *.csv: the scanner ignores it until renamed
    tmp.write_bytes(data)
    try:
        inv = CsvInventory(tmp)
    except InventoryError as exc:
        tmp.unlink(missing_ok=True)
        raise HTTPException(400, f"{exc.code}: {exc.message.replace(tmp.name, name)}")
    tmp.replace(intake / name)
    job = queue.enqueue(s, "inventory_scan", {}, priority=5, idempotency_key="inventory_scan:upload",
                        created_by=p.username)
    s.commit()
    return {"job_id": job.id, "assets": len(inv.assets), "software": len(inv.software),
            "installations": len(inv.installations)}


TEMPLATE_CSV = (
    "hostname,asset_type,os_family,os_name,os_version,criticality,environment,business_unit,owner,"
    "software_name,software_version,publisher,install_path\n"
    "WEB-01,server,linux,Ubuntu 22.04 LTS,22.04,critical,production,E-Commerce,web-team,OpenSSL,3.0.2,OpenSSL Project,\n"
    "PC-07,workstation,windows,Microsoft Windows 11 Enterprise,10.0.22631,medium,production,Finance,j.doe,"
    "7-Zip 24.08 (x64),24.08,Igor Pavlov,C:\\Program Files\\7-Zip\n")


@router.get("/inventory/template")
def inventory_template(_: Principal = Depends(require("exposures.view"))):
    """Example software catalogue: required columns are hostname and software_name (docs/inventory-csv.md)."""
    from fastapi.responses import Response
    return Response(TEMPLATE_CSV, media_type="text/csv",
                    headers={"Content-Disposition": 'attachment; filename="software-catalogue-template.csv"'})
