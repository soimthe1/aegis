"""Report templates. Each returns a ReportDoc (format-neutral); render.py writes CSV, XLSX or PDF.
Every report states both freshness clocks so readers know how current its conclusions are."""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import text
from sqlalchemy.orm import Session

from app.freshness import freshness
from app.reports import analytics as A


@dataclass
class Section:
    title: str
    columns: list[str]
    rows: list[list]
    note: str = ""


@dataclass
class ReportDoc:
    title: str
    subtitle: str
    summary: list[tuple[str, str]]
    sections: list[Section] = field(default_factory=list)
    generated_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))


def _fresh(s: Session) -> list[tuple[str, str]]:
    f = freshness(s)
    i, v = f["intelligence"], f["inventory"]
    return [("Vulnerability intelligence", f"{i['age_hours']} h old (bundle #{i['latest_sequence']}, {i['completeness']})"
             if i["age_hours"] is not None else "no bundle imported"),
            ("Software catalogue", f"{v['age_hours']} h old" if v["age_hours"] is not None else "never imported")]


def _top_exposures(s: Session, where: str = "TRUE", limit: int = 100) -> Section:
    rows = s.execute(text(f"""
        SELECT v.cve_id, p.vendor || ' ' || p.product, sv.version, x.risk_band, round(x.risk_score::numeric, 1),
               v.cvss_score, v.epss, CASE WHEN v.kev THEN 'yes' ELSE 'no' END, x.asset_count, x.server_count,
               x.workstation_count, COALESCE(x.first_unaffected_version, 'No confirmed fixed version'),
               x.match_status, x.exception_state, x.remediation_state
        FROM exposure x JOIN vulnerability v ON v.id = x.vulnerability_id
        JOIN software_version sv ON sv.id = x.software_version_id JOIN software_product p ON p.id = sv.product_id
        WHERE x.status = 'open' AND {where}
        ORDER BY x.risk_score DESC NULLS LAST, x.asset_count DESC LIMIT :n"""), {"n": limit}).all()
    return Section("Exposures (highest organisational risk first)",
                   ["CVE", "Product", "Version", "Risk", "Score", "CVSS", "EPSS", "KEV", "Assets", "Servers",
                    "Workstations", "First unaffected version", "Applicability", "Exception", "Remediation"],
                   [[_v(c) for c in r] for r in rows])


def _v(value):
    if value is None:
        return ""
    if hasattr(value, "is_finite"):
        return float(value)
    return value


def executive_summary(s: Session, params: dict) -> ReportDoc:
    c = A.counts(s)
    ch = A.changes_since_previous_bundle(s)
    doc = ReportDoc("Executive Summary", "Vulnerability exposure and remediation posture", _fresh(s) + [
        ("Open exposures", str(c["open"])), ("Critical", str(c["critical"])), ("High", str(c["high"])),
        ("KEV vulnerabilities affecting us", str(c["kev_vulnerabilities"])), ("High EPSS (>= 0.7)", str(c["high_epss"])),
        ("Affected servers", str(c["assets"]["servers"])), ("Affected workstations", str(c["assets"]["workstations"])),
        ("New since previous bundle", str(ch.get("new_exposures", 0))),
    ])
    doc.sections.append(Section("Top risky products", ["Vendor", "Product", "Exposures", "Vulnerabilities",
                                                        "Affected assets", "Highest risk"],
                                [[p["vendor"], p["product"], p["exposures"], p["vulnerabilities"], p["affected_assets"],
                                  round(p["max_risk"] or 0, 1)] for p in A.top_products(s, 10)]))
    doc.sections.append(Section("Top priority vulnerabilities", ["CVE", "Severity", "CVSS", "EPSS", "KEV", "Risk",
                                                                 "Affected assets"],
                                [[v["cve_id"], v["severity"], v["cvss_score"], v["epss"], "yes" if v["kev"] else "no",
                                  round(v["risk_score"] or 0, 1), v["affected_assets"]] for v in A.top_vulnerabilities(s, 10)]))
    m = A.mttr(s)
    doc.sections.append(Section("Remediation", ["Measure", "Value"], [
        ["Mean time to remediate (days, 90 d)", m["mean_days"] or "n/a"], ["Resolved exposures (90 d)", m["resolved"]],
        *[[f"SLA on time - {r['band']} ({r['sla_days']} d)", f"{r['percent']} %" if r["percent"] is not None else "n/a"]
          for r in A.sla_performance(s)]]))
    return doc


def operational(s: Session, params: dict) -> ReportDoc:
    doc = ReportDoc("Operational Vulnerability Report", "All open exposures with evidence summary", _fresh(s))
    doc.sections.append(_top_exposures(s, limit=int(params.get("limit", 2000))))
    return doc


def weekly_trend(s: Session, params: dict) -> ReportDoc:
    t = A.trend(s, 7)
    doc = ReportDoc("Weekly Trend Report", "Exposure movement over the last 7 days", _fresh(s))
    doc.sections.append(Section("Daily open exposures", ["Day", "Open", "Critical", "High", "Medium", "Low", "KEV",
                                                         "High EPSS"],
                                [[d["day"], d.get("exposures_open"), d.get("exposures_open_critical"),
                                  d.get("exposures_open_high"), d.get("exposures_open_medium"),
                                  d.get("exposures_open_low"), d.get("kev_exposures"), d.get("high_epss_exposures")]
                                 for d in t]))
    doc.sections.append(Section("New vs resolved", ["Day", "New", "Resolved"],
                                [[m["day"], m["new"], m["resolved"]] for m in A.movement(s, 7)]))
    return doc


def remediation_status(s: Session, params: dict) -> ReportDoc:
    p = A.remediation_posture(s)
    doc = ReportDoc("Remediation Status", "Campaigns, tasks and SLA performance", _fresh(s) + [
        ("Overdue tasks", str(p["overdue_tasks"])), ("Exceptions expiring in 30 days", str(p["exceptions_expiring_30d"]))])
    rows = s.execute(text("""
        SELECT t.id, c.name, t.title, t.owner, t.priority, t.status, t.due_date, v.cve_id, x.asset_count
        FROM remediation_task t LEFT JOIN remediation_campaign c ON c.id = t.campaign_id
        LEFT JOIN exposure x ON x.id = t.exposure_id LEFT JOIN vulnerability v ON v.id = x.vulnerability_id
        ORDER BY t.due_date NULLS LAST""")).all()
    doc.sections.append(Section("Tasks", ["#", "Campaign", "Task", "Owner", "Priority", "Status", "Due", "CVE",
                                          "Assets still affected"], [[_v(c) for c in r] for r in rows]))
    doc.sections.append(Section("SLA performance", ["Risk band", "SLA days", "On time", "Resolved", "Overdue", "%"],
                                [[r["band"], r["sla_days"], r["on_time"], r["resolved"], r["overdue"], r["percent"]]
                                 for r in A.sla_performance(s)]))
    return doc


def kev_exposure(s: Session, params: dict) -> ReportDoc:
    doc = ReportDoc("KEV Exposure Report", "CISA Known Exploited Vulnerabilities present in this environment", _fresh(s))
    rows = s.execute(text("""
        SELECT v.cve_id, k.vulnerability_name, k.date_added, k.due_date, k.required_action, k.known_ransomware_use,
               count(DISTINCT x.id), sum(x.asset_count)
        FROM exposure x JOIN vulnerability v ON v.id = x.vulnerability_id JOIN kev_entry k ON k.cve_id = v.cve_id
        WHERE x.status = 'open' AND k.present GROUP BY v.cve_id, k.cve_id ORDER BY k.date_added DESC""")).all()
    doc.sections.append(Section("KEV vulnerabilities affecting us", ["CVE", "Name (CISA)", "Added to KEV",
                                                                      "CISA due date", "Required action (CISA)",
                                                                      "Ransomware use", "Exposures", "Assets"],
                                [[_v(c) for c in r] for r in rows],
                                note="CISA due dates apply to US federal agencies; shown as source context."))
    return doc


def mapping_quality(s: Session, params: dict) -> ReportDoc:
    q = A.mapping_quality(s)
    doc = ReportDoc("Software Mapping Quality", "How much of the inventory can be matched to vulnerability data",
                    _fresh(s) + [("Mapped identities", f"{q['mapped_percent']} %"), ("Total identities", str(q["total"]))])
    doc.sections.append(Section("Identities by resolution status", ["Status", "Identities", "Installations"],
                                [[k, v, q["installations_by_status"].get(k, 0)] for k, v in sorted(q["by_status"].items())]))
    rows = s.execute(text("""SELECT raw_name, raw_version, publisher, resolution_status, resolution_confidence, asset_count
                             FROM software_observation WHERE present AND resolution_status IN ('needs_review','unmapped')
                             ORDER BY asset_count DESC LIMIT 200""")).all()
    doc.sections.append(Section("Unresolved identities (largest footprint first)",
                                ["Name", "Version", "Publisher", "Status", "Confidence", "Assets"],
                                [[_v(c) for c in r] for r in rows],
                                note="Unmapped software cannot be matched: 'no known exposure' is not 'safe'."))
    return doc


def feed_health(s: Session, params: dict) -> ReportDoc:
    f = freshness(s)
    cov = f["intelligence"]["coverage"]
    doc = ReportDoc("Bundle / Feed Health", "Offline intelligence imports and completeness", _fresh(s) + [
        ("Completeness", cov["state"]), ("Unresolved missing sequences", str(cov["unresolved_missing_sequences"]))])
    rows = s.execute(text("""
        SELECT i.id, i.file_name, b.bundle_type, b.sequence, b.source_created_at, i.status, i.error_code,
               i.archive_size, i.archive_sha256, i.finished_at
        FROM bundle_import i LEFT JOIN bundle b ON b.id = i.bundle_id ORDER BY i.id DESC LIMIT 100""")).all()
    doc.sections.append(Section("Import history", ["#", "File", "Type", "Sequence", "Created", "Result", "Error",
                                                   "Bytes", "SHA-256", "Finished"], [[_v(c) for c in r] for r in rows]))
    doc.sections.append(Section("Coverage gaps", ["Provider", "From", "To", "After sequence", "Before sequence"],
                                [[p["provider"], g["from"], g["to"], g["after_sequence"], g["before_sequence"]]
                                 for p in cov["providers"] for g in p["gaps"]]))
    return doc


def exception_report(s: Session, params: dict) -> ReportDoc:
    doc = ReportDoc("Exception Report", "Accepted risks, their scope and expiry", _fresh(s))
    rows = s.execute(text("""
        SELECT e.id, v.cve_id, p.vendor || ' ' || p.product, sv.version, e.status, e.requested_by, e.decided_by,
               e.expires_at, CASE WHEN e.asset_scope IS NULL THEN 'all affected' ELSE jsonb_array_length(e.asset_scope)::text || ' assets' END,
               e.justification, e.compensating_controls
        FROM risk_exception e JOIN exposure x ON x.id = e.exposure_id JOIN vulnerability v ON v.id = x.vulnerability_id
        JOIN software_version sv ON sv.id = x.software_version_id JOIN software_product p ON p.id = sv.product_id
        ORDER BY e.expires_at""")).all()
    doc.sections.append(Section("Exceptions", ["#", "CVE", "Product", "Version", "Status", "Requested by", "Decided by",
                                               "Expires", "Scope", "Justification", "Compensating controls"],
                                [[_v(c) for c in r] for r in rows]))
    return doc


TEMPLATES = {
    "executive_summary": ("Executive Summary", "High-level posture, key trends and top risks for leadership.", executive_summary),
    "operational": ("Operational Vulnerability Report", "Every open exposure with risk, evidence and state.", operational),
    "weekly_trend": ("Weekly Trend Report", "7-day trend, top movement and new vs resolved.", weekly_trend),
    "remediation_status": ("Remediation Status", "Campaigns, tasks, owners and SLA performance.", remediation_status),
    "kev_exposure": ("KEV Exposure Report", "CISA known exploited vulnerabilities present here.", kev_exposure),
    "mapping_quality": ("Software Mapping Quality", "Mapped vs unmapped identities and review backlog.", mapping_quality),
    "feed_health": ("Bundle/Feed Health", "Import history, failures and coverage gaps.", feed_health),
    "exception_report": ("Exception Report", "Accepted risks with scope, approvers and expiry.", exception_report),
}
