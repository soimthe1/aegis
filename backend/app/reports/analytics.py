"""Analytics queries shared by the dashboard, Reports & Analytics and generated reports."""
from __future__ import annotations

from datetime import date, datetime, timedelta, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.models import ApplicationSetting

BANDS = ("critical", "high", "medium", "low")


def _today() -> date:
    return datetime.now(timezone.utc).date()


def sla_days(s: Session) -> dict:
    row = s.get(ApplicationSetting, "sla_days")
    return {**{"critical": 15, "high": 30, "medium": 90, "low": 180}, **((row.value if row else {}) or {})}


def counts(s: Session) -> dict:
    r = s.execute(text("""
        SELECT count(*) FILTER (WHERE x.status = 'open') AS open,
               count(*) FILTER (WHERE x.status = 'open' AND x.risk_band = 'critical') AS critical,
               count(*) FILTER (WHERE x.status = 'open' AND x.risk_band = 'high') AS high,
               count(*) FILTER (WHERE x.status = 'open' AND x.risk_band = 'medium') AS medium,
               count(*) FILTER (WHERE x.status = 'open' AND x.risk_band = 'low') AS low,
               count(*) FILTER (WHERE x.status = 'open' AND v.kev) AS kev_exposures,
               count(DISTINCT x.vulnerability_id) FILTER (WHERE x.status = 'open' AND v.kev) AS kev_vulnerabilities,
               count(*) FILTER (WHERE x.status = 'open' AND v.epss >= 0.7) AS high_epss,
               count(*) FILTER (WHERE x.status = 'open' AND x.first_unaffected_version IS NOT NULL) AS fix_known,
               count(*) FILTER (WHERE x.status = 'open' AND x.match_status = 'conditional') AS conditional,
               count(*) FILTER (WHERE x.status = 'open' AND x.exception_state = 'active') AS excepted,
               count(DISTINCT x.vulnerability_id) FILTER (WHERE x.status = 'open') AS vulnerabilities
        FROM exposure x JOIN vulnerability v ON v.id = x.vulnerability_id""")).mappings().one()
    # Aggregate per software version first (tens of rows), then walk installations once.
    assets = s.execute(text("""
        WITH sv AS (SELECT software_version_id, bool_or(first_unaffected_version IS NOT NULL) AS fix
                    FROM exposure WHERE status = 'open' GROUP BY software_version_id)
        SELECT count(DISTINCT a.id) AS affected,
               count(DISTINCT a.id) FILTER (WHERE a.asset_type = 'server') AS servers,
               count(DISTINCT a.id) FILTER (WHERE a.asset_type = 'workstation') AS workstations,
               count(DISTINCT a.id) FILTER (WHERE a.criticality = 'critical') AS business_critical,
               count(DISTINCT a.id) FILTER (WHERE a.internet_facing) AS internet_facing,
               count(DISTINCT a.id) FILTER (WHERE a.internet_facing IS NOT NULL) AS internet_facing_known,
               count(DISTINCT a.id) FILTER (WHERE sv.fix) AS with_fix_known
        FROM sv JOIN software_observation o ON o.software_version_id = sv.software_version_id
             AND o.resolution_status IN ('auto','approved')
        JOIN installation i ON i.observation_id = o.id AND i.present
        JOIN asset a ON a.id = i.asset_id AND a.present""")).mappings().one()
    inventory = s.execute(text("""SELECT count(*) FILTER (WHERE present) AS assets,
                                         count(*) FILTER (WHERE present AND asset_type = 'server') AS servers,
                                         count(*) FILTER (WHERE present AND asset_type = 'workstation') AS workstations
                                  FROM asset""")).mappings().one()
    return {**dict(r), "assets": dict(assets), "inventory": dict(inventory)}


def changes_since_previous_bundle(s: Session) -> dict:
    """Movement caused by the latest completed import vs. before it."""
    row = s.execute(text("""SELECT id, bundle_id FROM bundle_import WHERE status = 'completed'
                            ORDER BY finished_at DESC LIMIT 1""")).first()
    if row is None:
        return {"import_id": None}
    m = s.execute(text("""
        SELECT count(*) FILTER (WHERE e.event IN ('detected','reopened')) AS new_exposures,
               count(*) FILTER (WHERE e.event = 'resolved') AS resolved_exposures,
               count(*) FILTER (WHERE e.event = 'applicability_changed') AS applicability_changed,
               count(*) FILTER (WHERE e.event IN ('detected','reopened') AND x.risk_band = 'critical') AS new_critical
        FROM exposure_event e JOIN exposure x ON x.id = e.exposure_id
        WHERE e.cause_type = 'bundle' AND e.cause_ref = :imp"""), {"imp": str(row.id)}).mappings().one()
    c = s.execute(text("""SELECT kind, count(*) FROM vulnerability_change WHERE import_id = :imp GROUP BY kind"""),
                  {"imp": row.id}).all()
    return {"import_id": row.id, "bundle_id": row.bundle_id, **dict(m), "vulnerability_changes": dict(c)}


def trend(s: Session, days: int = 30, metrics: tuple[str, ...] | None = None) -> list[dict]:
    start = _today() - timedelta(days=days - 1)
    metrics = metrics or ("exposures_open", "exposures_open_critical", "exposures_open_high", "exposures_open_medium",
                          "exposures_open_low", "kev_exposures", "kev_vulnerabilities", "kev_affected_assets",
                          "high_epss_exposures", "affected_assets", "exposures_detected_today",
                          "exposures_resolved_today", "tasks_open", "tasks_completed_today", "exceptions_active")
    rows = s.execute(text("""SELECT day, metric, value FROM metric_snapshot WHERE day >= :d AND metric = ANY(:m)
                             ORDER BY day"""), {"d": start, "m": list(metrics)}).all()
    by_day: dict[date, dict] = {}
    for day, metric, value in rows:
        by_day.setdefault(day, {"day": day.isoformat()})[metric] = value
    return [by_day[d] for d in sorted(by_day)]


def top_products(s: Session, limit: int = 10, by: str = "assets") -> list[dict]:
    order = "affected_assets DESC NULLS LAST" if by == "assets" else "max_risk DESC NULLS LAST"
    rows = s.execute(text(f"""
        WITH ex AS (SELECT sv.product_id, count(*) AS exposures, count(DISTINCT x.vulnerability_id) AS vulnerabilities,
                           max(x.risk_score) AS max_risk
                    FROM exposure x JOIN software_version sv ON sv.id = x.software_version_id
                    WHERE x.status = 'open' GROUP BY sv.product_id),
             svs AS (SELECT DISTINCT software_version_id FROM exposure WHERE status = 'open'),
             assets AS (SELECT sv.product_id, count(DISTINCT i.asset_id) AS affected_assets
                        FROM svs JOIN software_version sv ON sv.id = svs.software_version_id
                        JOIN software_observation o ON o.software_version_id = sv.id AND o.resolution_status IN ('auto','approved')
                        JOIN installation i ON i.observation_id = o.id AND i.present
                        JOIN asset a ON a.id = i.asset_id AND a.present
                        GROUP BY sv.product_id)
        SELECT p.id, p.vendor, p.product, ex.exposures, ex.max_risk, ex.vulnerabilities,
               COALESCE(assets.affected_assets, 0) AS affected_assets
        FROM ex JOIN software_product p ON p.id = ex.product_id LEFT JOIN assets ON assets.product_id = ex.product_id
        ORDER BY {order} LIMIT :n"""), {"n": limit}).mappings().all()
    return [dict(r) for r in rows]


def top_vulnerabilities(s: Session, limit: int = 10) -> list[dict]:
    rows = s.execute(text("""
        SELECT v.id, v.cve_id, v.title, left(v.description, 200) AS description, v.severity,
               v.cvss_score, v.epss, v.kev, max(x.risk_score) AS risk_score,
               (array_agg(x.risk_band ORDER BY x.risk_score DESC NULLS LAST))[1] AS risk_band,
               sum(x.asset_count) AS affected_assets
        FROM exposure x JOIN vulnerability v ON v.id = x.vulnerability_id
        WHERE x.status = 'open' AND x.exception_state <> 'active'
        GROUP BY v.id ORDER BY max(x.risk_score) DESC NULLS LAST, sum(x.asset_count) DESC LIMIT :n"""),
        {"n": limit}).mappings().all()
    return [dict(r) | {"cvss_score": float(r["cvss_score"]) if r["cvss_score"] is not None else None} for r in rows]


def distribution(s: Session) -> dict:
    c = counts(s)
    return {"servers": c["assets"]["servers"], "workstations": c["assets"]["workstations"],
            "affected_total": c["assets"]["affected"],
            "by_band": {b: c[b] for b in BANDS}}


def mttr(s: Session, days: int = 90) -> dict:
    row = s.execute(text("""
        SELECT count(*) AS resolved, avg(extract(epoch FROM resolved_at - first_detected_at)) / 86400 AS mean_days,
               percentile_cont(0.5) WITHIN GROUP (ORDER BY extract(epoch FROM resolved_at - first_detected_at) / 86400)
                 AS median_days
        FROM exposure WHERE status = 'resolved' AND resolved_at >= now() - make_interval(days => :d)
          AND resolution_reason IN ('software_not_present', 'no_longer_applicable')"""), {"d": days}).mappings().one()
    return {"resolved": row["resolved"], "mean_days": round(float(row["mean_days"]), 1) if row["mean_days"] else None,
            "median_days": round(float(row["median_days"]), 1) if row["median_days"] else None, "window_days": days}


def sla_performance(s: Session) -> list[dict]:
    """Per band: exposures resolved within SLA vs. all resolved or open-and-overdue (last 180 days)."""
    sla = sla_days(s)
    out = []
    for band in BANDS:
        r = s.execute(text("""
            SELECT count(*) FILTER (WHERE status = 'resolved' AND resolved_at - first_detected_at <= make_interval(days => :d)) AS on_time,
                   count(*) FILTER (WHERE status = 'resolved') AS resolved,
                   count(*) FILTER (WHERE status = 'open' AND now() - first_detected_at > make_interval(days => :d)
                                    AND exception_state <> 'active') AS overdue,
                   count(*) FILTER (WHERE status = 'open') AS open
            FROM exposure WHERE risk_band = :b AND first_detected_at >= now() - interval '180 days'"""),
            {"d": sla[band], "b": band}).mappings().one()
        measured = r["resolved"] + r["overdue"]
        out.append({"band": band, "sla_days": sla[band], "on_time": r["on_time"], "resolved": r["resolved"],
                    "overdue": r["overdue"], "open": r["open"],
                    "percent": round(100 * r["on_time"] / measured, 1) if measured else None})
    return out


def aging(s: Session) -> list[dict]:
    rows = s.execute(text("""
        SELECT CASE WHEN age > 90 THEN '>90' WHEN age > 60 THEN '61-90' WHEN age > 30 THEN '31-60'
                    WHEN age > 7 THEN '8-30' ELSE '0-7' END AS bucket, count(*) AS n
        FROM (SELECT extract(day FROM now() - first_detected_at) AS age FROM exposure
              WHERE status = 'open' AND exception_state <> 'active') q GROUP BY 1""")).all()
    got = dict(rows)
    return [{"bucket": b, "count": got.get(b, 0)} for b in (">90", "61-90", "31-60", "8-30", "0-7")]


def movement(s: Session, days: int = 30) -> list[dict]:
    rows = s.execute(text("""
        SELECT date_trunc('day', at)::date AS day,
               count(*) FILTER (WHERE event IN ('detected','reopened')) AS new,
               count(*) FILTER (WHERE event = 'resolved') AS resolved
        FROM exposure_event WHERE at >= now() - make_interval(days => :d) GROUP BY 1 ORDER BY 1"""), {"d": days}).all()
    return [{"day": d.isoformat(), "new": n, "resolved": r} for d, n, r in rows]


def remediation_posture(s: Session) -> dict:
    tasks = dict(s.execute(text("SELECT status, count(*) FROM remediation_task GROUP BY status")).all())
    exc = dict(s.execute(text("SELECT status, count(*) FROM risk_exception GROUP BY status")).all())
    overdue = s.scalar(text("""SELECT count(*) FROM remediation_task WHERE due_date < CURRENT_DATE
                               AND status NOT IN ('completed','cancelled')"""))
    expiring = s.scalar(text("""SELECT count(*) FROM risk_exception WHERE status = 'approved'
                                AND expires_at <= CURRENT_DATE + 30"""))
    return {"tasks": tasks, "exceptions": exc, "overdue_tasks": overdue, "exceptions_expiring_30d": expiring}


def asset_type_distribution(s: Session) -> list[dict]:
    rows = s.execute(text("""
        WITH sv AS (SELECT software_version_id, count(*) AS n FROM exposure WHERE status = 'open' GROUP BY 1),
             per_asset AS (SELECT a.id, a.asset_type, sum(sv.n) AS exposures
                           FROM sv JOIN software_observation o ON o.software_version_id = sv.software_version_id
                                AND o.resolution_status IN ('auto','approved')
                           JOIN installation i ON i.observation_id = o.id AND i.present
                           JOIN asset a ON a.id = i.asset_id AND a.present GROUP BY a.id, a.asset_type)
        SELECT asset_type, sum(exposures)::bigint AS exposures, count(*) AS assets FROM per_asset GROUP BY asset_type
        """)).mappings().all()
    return [dict(r) for r in rows]


def mapping_quality(s: Session) -> dict:
    rows = dict(s.execute(text("""SELECT resolution_status, count(*) FROM software_observation WHERE present
                                  GROUP BY resolution_status""")).all())
    weighted = dict(s.execute(text("""SELECT resolution_status, sum(asset_count) FROM software_observation
                                      WHERE present GROUP BY resolution_status""")).all())
    total = sum(rows.values()) or 1
    mapped = rows.get("auto", 0) + rows.get("approved", 0)
    return {"by_status": rows, "installations_by_status": {k: int(v or 0) for k, v in weighted.items()},
            "mapped_percent": round(100 * mapped / total, 1), "total": sum(rows.values())}
