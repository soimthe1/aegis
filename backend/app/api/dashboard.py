"""Executive dashboard: one call, everything deterministic and source-backed."""
from __future__ import annotations

from datetime import timedelta

from fastapi import APIRouter, Depends, Query
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.auth.core import Principal, require
from app.db import get_session
from app.freshness import freshness
from app.models import Bundle, BundleImport
from app.reports import analytics as A

router = APIRouter(prefix="/api/dashboard", tags=["dashboard"])

KPI_METRICS = {"critical": "exposures_open_critical", "kev_vulnerabilities": "kev_vulnerabilities",
               "high_epss": "high_epss_exposures", "open": "exposures_open"}


def _previous_snapshot(s: Session, before) -> dict:
    """Metric values from the last daily snapshot before the latest bundle import (for 'vs previous')."""
    if before is None:
        return {}
    row = s.execute(text("SELECT max(day) FROM metric_snapshot WHERE day < :d"), {"d": before.date()}).scalar()
    if row is None:
        return {}
    vals = dict(s.execute(text("SELECT metric, value FROM metric_snapshot WHERE day = :d"), {"d": row}).all())
    return {"day": row.isoformat(), **vals}


def recommended_actions(s: Session, c: dict, fresh: dict) -> list[dict]:
    acts: list[dict] = []
    q = lambda sql: s.scalar(text(sql)) or 0  # noqa: E731
    if c["kev_vulnerabilities"]:
        acts.append({"key": "kev", "severity": "critical", "count": c["kev_vulnerabilities"],
                     "title": f"Prioritise remediation of {c['kev_vulnerabilities']} known exploited (KEV) vulnerabilities",
                     "detail": "Listed by CISA as exploited in the wild and present on our assets.",
                     "link": "/exposures?kev=true"})
    if c["critical"]:
        acts.append({"key": "critical", "severity": "critical", "count": c["critical"],
                     "title": f"Address {c['critical']} critical-risk exposures",
                     "detail": "Highest organisational risk score band.", "link": "/exposures?band=critical"})
    if c["high_epss"]:
        acts.append({"key": "epss", "severity": "high", "count": c["high_epss"],
                     "title": f"Review {c['high_epss']} exposures with EPSS >= 0.7",
                     "detail": "High probability of exploitation in the next 30 days (FIRST EPSS).",
                     "link": "/exposures?epss_min=0.7"})
    gaps = [g for p in fresh["intelligence"]["coverage"]["providers"] for g in p["gaps"]]
    if gaps:
        acts.append({"key": "gap", "severity": "high", "count": len(gaps),
                     "title": "Intelligence coverage gap: request a recovery bundle",
                     "detail": f"No bundle covers {gaps[0]['from']} .. {gaps[0]['to']}.", "link": "/bundles"})
    review = q("SELECT count(*) FROM software_observation WHERE present AND resolution_status IN ('needs_review','unmapped')")
    if review:
        acts.append({"key": "mapping", "severity": "medium", "count": review,
                     "title": f"Resolve {review} software identities in Mapping Review",
                     "detail": "Unmapped software cannot be matched; its exposure is unknown.", "link": "/mapping"})
    app_rev = q("SELECT count(*) FROM applicability_review WHERE status = 'open'")
    if app_rev:
        acts.append({"key": "applicability", "severity": "medium", "count": app_rev,
                     "title": f"Decide {app_rev} applicability reviews",
                     "detail": "Unsupported configuration logic or CVEs not yet analysed by NVD.",
                     "link": "/mapping?tab=applicability"})
    overdue = q("SELECT count(*) FROM remediation_task WHERE due_date < CURRENT_DATE AND status NOT IN ('completed','cancelled')")
    if overdue:
        acts.append({"key": "overdue", "severity": "medium", "count": overdue,
                     "title": f"{overdue} remediation tasks are overdue", "detail": "Past their due date.",
                     "link": "/remediation?tab=tasks&overdue=true"})
    expiring = q("SELECT count(*) FROM risk_exception WHERE status = 'approved' AND expires_at <= CURRENT_DATE + 14")
    if expiring:
        acts.append({"key": "expiring", "severity": "low", "count": expiring,
                     "title": f"{expiring} exceptions expire within 14 days", "detail": "Renew or remediate.",
                     "link": "/remediation?tab=exceptions"})
    for key, label in (("intelligence", "Vulnerability intelligence"), ("inventory", "Software catalogue")):
        if fresh[key]["stale"]:
            acts.append({"key": f"stale_{key}", "severity": "high", "count": None,
                         "title": f"{label} is stale", "detail": f"Age {fresh[key]['age_hours']} h, threshold "
                         f"{fresh[key]['threshold_hours']} h. Conclusions may be outdated.", "link": "/admin/health"})
    return acts


@router.get("")
def dashboard(days: int = Query(30, ge=7, le=365), _: Principal = Depends(require("dashboard.view")),
              s: Session = Depends(get_session)):
    c = A.counts(s)
    fresh = freshness(s)
    last = s.execute(select(BundleImport, Bundle).join(Bundle, Bundle.id == BundleImport.bundle_id, isouter=True)
                     .where(BundleImport.status == "completed").order_by(BundleImport.finished_at.desc()).limit(1)).first()
    latest = None
    if last:
        imp, b = last
        latest = {"import_id": imp.id, "file_name": imp.file_name, "finished_at": imp.finished_at,
                  "bundle_type": b.bundle_type if b else None, "sequence": b.sequence if b else None,
                  "created_at": b.source_created_at if b else None, "status": imp.status, "stats": {
                      k: v for k, v in (imp.stats or {}).items() if k in ("nvd", "kev", "epss")},
                  "sha256": imp.archive_sha256}
    prev = _previous_snapshot(s, last[0].finished_at - timedelta(seconds=1) if last else None)
    return {
        "counts": c,
        "previous": {k: prev.get(m) for k, m in KPI_METRICS.items()} | {"day": prev.get("day"),
                                                                         "affected_assets": prev.get("affected_assets")},
        "changes": A.changes_since_previous_bundle(s),
        "trend": A.trend(s, days),
        "top_products": A.top_products(s, 10),
        "top_vulnerabilities": A.top_vulnerabilities(s, 10),
        "distribution": {"servers": c["assets"]["servers"], "workstations": c["assets"]["workstations"],
                         "affected_total": c["assets"]["affected"], "by_band": {b: c[b] for b in A.BANDS}},
        "latest_bundle": latest,
        "freshness": fresh,
        "actions": recommended_actions(s, c, fresh),
    }
