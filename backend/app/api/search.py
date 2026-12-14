"""Global search (top bar): CVEs, software, assets."""
from __future__ import annotations

from fastapi import APIRouter, Depends, Query
from sqlalchemy import text
from sqlalchemy.orm import Session

from app.auth.core import Principal, require
from app.db import get_session

router = APIRouter(prefix="/api/search", tags=["search"])


@router.get("")
def search(q: str = Query(..., min_length=2, max_length=100), _: Principal = Depends(require("exposures.view")),
           s: Session = Depends(get_session)):
    term = f"%{q.strip()}%"
    cves = s.execute(text("""SELECT cve_id, severity, kev, left(COALESCE(title, description), 120) AS label
                             FROM vulnerability WHERE cve_id ILIKE :t OR title ILIKE :t
                             ORDER BY (cve_id ILIKE :exact) DESC, last_modified DESC LIMIT 6"""),
                     {"t": term, "exact": q.strip()}).mappings().all()
    software = s.execute(text("""SELECT o.id, o.raw_name, o.raw_version, o.asset_count FROM software_observation o
                                 WHERE o.present AND (o.raw_name ILIKE :t OR o.publisher ILIKE :t)
                                 ORDER BY o.asset_count DESC LIMIT 6"""), {"t": term}).mappings().all()
    assets = s.execute(text("""SELECT id, hostname, asset_type, business_unit FROM asset
                               WHERE present AND (hostname ILIKE :t OR fqdn ILIKE :t OR array_to_string(ip_addresses,' ') ILIKE :t)
                               ORDER BY hostname LIMIT 6"""), {"t": term}).mappings().all()
    return {"vulnerabilities": [dict(r) for r in cves], "software": [dict(r) for r in software],
            "assets": [dict(r) for r in assets]}
