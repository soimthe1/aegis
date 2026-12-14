"""Vulnerability knowledge base browser and the Vulnerability Detail page."""
from __future__ import annotations

from datetime import datetime

from fastapi import APIRouter, Depends, HTTPException, Query
from sqlalchemy import exists, or_, select, text
from sqlalchemy.orm import Session

from app import ai_providers
from app.api.common import Page, order, paginate, plain
from app.auth.core import Principal, require
from app.config import settings
from app.db import get_session
from app.models import (AffectedConfiguration, BundleImport, CnaAffected, CpeMatch, CvssMetric, EpssHistory, EpssScore,
                        Exposure, KevEntry, KevEntryHistory, SoftwareProduct, SoftwareVersion, Vulnerability,
                        VulnerabilityReference, VulnerabilityRevision)

router = APIRouter(prefix="/api/vulnerabilities", tags=["vulnerabilities"])

SORT = {"cve": Vulnerability.cve_id, "cvss": Vulnerability.cvss_score, "epss": Vulnerability.epss,
        "published": Vulnerability.published, "modified": Vulnerability.last_modified, "kev": Vulnerability.kev}


def _get(s: Session, cve_id: str) -> Vulnerability:
    v = s.scalar(select(Vulnerability).where(Vulnerability.cve_id == cve_id.upper()))
    if v is None:
        raise HTTPException(404, f"{cve_id} is not in the local knowledge base")
    return v


@router.get("")
def list_vulnerabilities(page: Page = Depends(), q: str | None = None, severity: list[str] = Query(default=[]),
                         kev: bool | None = None, epss_min: float | None = None, exposed: bool | None = None,
                         applicability: str | None = None, include_rejected: bool = False,
                         published_since: datetime | None = None, sort: str | None = None,
                         _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    open_x = exists().where(Exposure.vulnerability_id == Vulnerability.id, Exposure.status == "open")
    qry = select(Vulnerability, open_x.label("exposed"))
    if q:
        term = f"%{q.strip()}%"
        qry = qry.where(or_(Vulnerability.cve_id.ilike(term), Vulnerability.title.ilike(term),
                            Vulnerability.description.ilike(term)))
    if severity:
        qry = qry.where(Vulnerability.severity.in_(severity))
    if kev is not None:
        qry = qry.where(Vulnerability.kev.is_(kev))
    if epss_min is not None:
        qry = qry.where(Vulnerability.epss >= epss_min)
    if exposed is not None:
        qry = qry.where(open_x if exposed else ~open_x)
    if applicability:
        qry = qry.where(Vulnerability.applicability_status == applicability)
    if not include_rejected:
        qry = qry.where(~Vulnerability.is_rejected)
    if published_since:
        qry = qry.where(Vulnerability.published >= published_since)
    qry = order(qry, sort, SORT, "-modified")
    return paginate(s, qry, page, lambda r: {
        "cve_id": r[0].cve_id, "title": r[0].title, "description": (r[0].description or "")[:240],
        "severity": r[0].severity, "cvss": plain(r[0].cvss_score), "cvss_version": r[0].cvss_version,
        "epss": r[0].epss, "kev": r[0].kev, "published": r[0].published, "last_modified": r[0].last_modified,
        "vuln_status": r[0].vuln_status, "applicability": r[0].applicability_status, "exposed": r[1]})


EN_WHY = {
    "rejected": "The CVE record is REJECTED by its source; it is kept for history only.",
    "kev": "Listed in the CISA Known Exploited Vulnerabilities catalog since {date}: exploited in the wild.",
    "kev_ransomware": "CISA reports known use in ransomware campaigns.",
    "epss": "FIRST EPSS estimates a {pct}% probability of exploitation activity in the next 30 days "
            "({percentile}th percentile, scored {date}).",
    "present": "Present on {assets} asset(s) here ({servers} server(s), {workstations} workstation(s)) through "
               "{versions} installed version(s): {products}.",
    "critical_assets": "Affected assets include systems the catalogue marks as business-critical.",
    "top_risk": "Highest organisational risk score here: {score} ({band}).",
    "conditional": "{n} exposure(s) are conditional: a platform or packaging condition could not be verified "
                   "automatically.",
    "fixed": "Source-stated first unaffected version(s): {versions}.",
    "no_fix": "No confirmed fixed version available from imported sources.",
    "none": "No installed software in the current inventory matches this vulnerability's applicability (from "
            "imported intelligence). This is not a statement that the environment is safe.",
}


def why_facts(v: Vulnerability, kev: KevEntry | None, ex: list[dict]) -> list[dict]:
    """Deterministic facts from sources and our exposure context (no AI): [{key, params}]. The UI
    translates them; `why_text` renders English for reports and AI prompts."""
    out: list[dict] = []
    add = lambda key, **params: out.append({"key": key, "params": params})  # noqa: E731
    if v.is_rejected:
        add("rejected")
    if kev and kev.present:
        add("kev", date=str(kev.date_added))
        if (kev.known_ransomware_use or "").lower() == "known":
            add("kev_ransomware")
    if v.epss is not None:
        add("epss", pct=f"{v.epss * 100:.1f}", percentile=f"{(v.epss_percentile or 0) * 100:.0f}", date=str(v.epss_date))
    open_ex = [e for e in ex if e["status"] == "open"]
    if not open_ex:
        add("none")
        return out
    products = sorted({f"{e['vendor']} {e['product']} {e['version']}" for e in open_ex})
    add("present", assets=sum(e["assets"] for e in open_ex), servers=sum(e["servers"] for e in open_ex),
        workstations=sum(e["workstations"] for e in open_ex), versions=len(products),
        products=", ".join(products[:5]) + (" ..." if len(products) > 5 else ""))
    if any(e["max_criticality"] == "critical" for e in open_ex):
        add("critical_assets")
    top = max(open_ex, key=lambda e: e["risk_score"] or 0)
    add("top_risk", score=top["risk_score"], band=top["risk_band"])
    cond = [e for e in open_ex if e["match_status"] == "conditional"]
    if cond:
        add("conditional", n=len(cond))
    fixed = sorted({e["fixed_version"] for e in open_ex if e["fixed_version"]})
    if fixed:
        add("fixed", versions=", ".join(fixed))
    else:
        add("no_fix")
    return out


def why_text(facts: list[dict]) -> list[str]:
    return [EN_WHY[f["key"]].format(**f["params"]) for f in facts]


@router.get("/{cve_id}")
def vulnerability_detail(cve_id: str, _: Principal = Depends(require("exposures.view")),
                         s: Session = Depends(get_session)):
    v = _get(s, cve_id)
    kev = s.get(KevEntry, v.cve_id)
    metrics = s.scalars(select(CvssMetric).where(CvssMetric.vulnerability_id == v.id)).all()
    refs = s.scalars(select(VulnerabilityReference).where(VulnerabilityReference.vulnerability_id == v.id)).all()
    configs = s.scalars(select(AffectedConfiguration).where(AffectedConfiguration.vulnerability_id == v.id)
                        .order_by(AffectedConfiguration.config_index)).all()
    matches = s.scalars(select(CpeMatch).where(CpeMatch.vulnerability_id == v.id).order_by(CpeMatch.id)).all()
    cna = s.scalars(select(CnaAffected).where(CnaAffected.vulnerability_id == v.id)).all()
    ex_rows = s.execute(select(Exposure, SoftwareVersion, SoftwareProduct)
                        .join(SoftwareVersion, SoftwareVersion.id == Exposure.software_version_id)
                        .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id)
                        .where(Exposure.vulnerability_id == v.id)
                        .order_by(Exposure.status, Exposure.risk_score.desc().nulls_last())).all()
    ex = [{"id": x.id, "status": x.status, "vendor": p.vendor, "product": p.product, "version": sv.version,
           "product_id": p.id, "software_version_id": sv.id, "assets": x.asset_count, "servers": x.server_count,
           "workstations": x.workstation_count, "risk_score": x.risk_score, "risk_band": x.risk_band,
           "match_status": x.match_status, "fixed_version": x.first_unaffected_version,
           "max_criticality": x.max_asset_criticality, "exception_state": x.exception_state,
           "remediation_state": x.remediation_state, "range": ((x.evidence or {}).get("matched") or [{}])[0].get("range"),
           "resolution_reason": x.resolution_reason} for x, sv, p in ex_rows]
    by_config: dict[int, list] = {}
    for m in matches:
        by_config.setdefault(m.configuration_id, []).append(
            {"criteria": m.criteria, "vendor": m.vendor, "product": m.product, "version": m.version,
             "update": m.update, "target_sw": m.target_sw, "start_including": m.version_start_including,
             "start_excluding": m.version_start_excluding, "end_including": m.version_end_including,
             "end_excluding": m.version_end_excluding})
    open_ex = [e for e in ex if e["status"] == "open"]
    asset_totals = s.execute(text("""
        SELECT count(DISTINCT a.id), count(DISTINCT a.id) FILTER (WHERE a.asset_type = 'server'),
               count(DISTINCT a.id) FILTER (WHERE a.asset_type = 'workstation')
        FROM exposure x JOIN software_observation o ON o.software_version_id = x.software_version_id
             AND o.resolution_status IN ('auto','approved')
        JOIN installation i ON i.observation_id = o.id AND i.present JOIN asset a ON a.id = i.asset_id AND a.present
        WHERE x.vulnerability_id = :v AND x.status = 'open'"""), {"v": v.id}).one()
    return {
        "cve_id": v.cve_id, "title": v.title, "description": v.description, "vuln_status": v.vuln_status,
        "is_rejected": v.is_rejected, "source_identifier": v.source_identifier, "published": v.published,
        "last_modified": v.last_modified, "severity": v.severity, "cvss": plain(v.cvss_score),
        "cvss_version": v.cvss_version, "cvss_vector": v.cvss_vector, "cvss_source": v.cvss_source,
        "epss": v.epss, "epss_percentile": v.epss_percentile, "epss_date": v.epss_date, "kev": v.kev,
        "cwe_ids": v.cwe_ids, "applicability_status": v.applicability_status, "revision_count": v.revision_count,
        "cvss_metrics": [{"version": m.version, "source": m.source, "type": m.type, "score": plain(m.base_score),
                          "severity": m.base_severity, "vector": m.vector} for m in metrics],
        "kev_entry": None if kev is None else {
            "present": kev.present, "date_added": kev.date_added, "due_date": kev.due_date, "name": kev.vulnerability_name,
            "required_action": kev.required_action, "known_ransomware_use": kev.known_ransomware_use,
            "short_description": kev.short_description, "notes": kev.notes, "catalog_version": kev.catalog_version,
            "removed_at": kev.removed_at},
        "references": [{"url": r.url, "source": r.source, "tags": r.tags} for r in refs],
        "configurations": [{"index": c.config_index, "operator": c.operator, "shape": c.shape,
                            "unsupported_reason": c.unsupported_reason, "platforms": c.platforms,
                            "criteria": by_config.get(c.id, [])} for c in configs],
        "cna_affected": [{"source": a.source, "vendor": a.vendor, "product": a.product, "versions": a.versions[:20]}
                         for a in cna],
        "exposures": ex,
        "affected_assets": {"total": asset_totals[0], "servers": asset_totals[1], "workstations": asset_totals[2],
                            "software_versions": len(open_ex)},
        "fixed_versions": sorted({e["fixed_version"] for e in open_ex if e["fixed_version"]}),
        "why_facts": (facts := why_facts(v, kev, ex)),
        "why_it_matters": why_text(facts),
        "ai_available": ai_providers.enabled(settings.ai_features.narratives_profile)
        if settings.ai_features.narratives_profile in settings.ai else False,
    }


@router.get("/{cve_id}/timeline")
def timeline(cve_id: str, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    v = _get(s, cve_id)
    events = []
    for r, imp in s.execute(select(VulnerabilityRevision, BundleImport)
                            .join(BundleImport, BundleImport.id == VulnerabilityRevision.import_id, isouter=True)
                            .where(VulnerabilityRevision.vulnerability_id == v.id)
                            .order_by(VulnerabilityRevision.revision)).all():
        cs = r.change_summary or {}
        kind = cs.get("kind", "modified")
        bits = []
        if "cvss" in cs:
            bits.append(f"CVSS {cs['cvss'][0]} -> {cs['cvss'][1]}")
        if "status" in cs:
            bits.append(f"status {cs['status'][0]} -> {cs['status'][1]}")
        if "applicability" in cs:
            bits.append("affected configurations changed")
        if cs.get("description"):
            bits.append("description updated")
        if "references" in cs:
            bits.append("references changed")
        events.append({"at": r.source_last_modified, "kind": f"nvd_{kind}", "revision": r.revision,
                       "title": {"published": "Published in NVD", "rejected": "Rejected by source"}.get(kind,
                                 f"NVD revision {r.revision}"),
                       "detail": "; ".join(bits), "source": "NVD", "bundle_id": r.bundle_id,
                       "import_id": r.import_id, "ingested_at": r.ingested_at,
                       "file_name": imp.file_name if imp else None})
    if v.published:
        events.append({"at": v.published, "kind": "published", "title": "CVE published", "source": "NVD",
                       "detail": v.source_identifier or ""})
    for h in s.scalars(select(KevEntryHistory).where(KevEntryHistory.cve_id == v.cve_id).order_by(KevEntryHistory.at)):
        title = {"added": "Added to CISA KEV", "updated": "CISA KEV entry updated", "removed": "Removed from CISA KEV"}
        when = h.raw.get("dateAdded") if (h.change == "added" and h.raw) else h.at
        events.append({"at": when, "kind": f"kev_{h.change}", "title": title[h.change], "source": "CISA KEV",
                       "detail": f"catalog {h.catalog_version}", "import_id": h.import_id})
    hist = s.scalars(select(EpssHistory).where(EpssHistory.cve_id == v.cve_id).order_by(EpssHistory.score_date)).all()
    for prev, cur in zip(hist, hist[1:]):
        if abs(cur.epss - prev.epss) >= 0.05:
            events.append({"at": cur.score_date, "kind": "epss_change", "source": "FIRST EPSS",
                           "title": f"EPSS {prev.epss:.3f} -> {cur.epss:.3f}", "detail": f"percentile {cur.percentile:.2f}"})
    for at, event, n in s.execute(text("""
            SELECT date_trunc('day', e.at), e.event, count(*) FROM exposure_event e JOIN exposure x ON x.id = e.exposure_id
            WHERE x.vulnerability_id = :v AND e.event IN ('detected','resolved','reopened','applicability_changed')
            GROUP BY 1, 2"""), {"v": v.id}).all():
        events.append({"at": at, "kind": f"exposure_{event}", "source": "this environment",
                       "title": {"detected": f"Detected on {n} software version(s) here",
                                 "resolved": f"Resolved for {n} software version(s)",
                                 "reopened": f"Re-opened for {n} software version(s)",
                                 "applicability_changed": f"Applicability changed for {n} software version(s)"}[event]})

    def key(e):
        at = e["at"]
        return at.isoformat() if hasattr(at, "isoformat") else str(at)
    events.sort(key=key, reverse=True)
    return {"cve_id": v.cve_id, "events": events,
            "epss_history": [{"date": h.score_date, "epss": h.epss, "percentile": h.percentile} for h in hist]}


@router.get("/{cve_id}/provenance")
def provenance(cve_id: str, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    v = _get(s, cve_id)
    revs = s.execute(select(VulnerabilityRevision.revision, VulnerabilityRevision.source_last_modified,
                            VulnerabilityRevision.content_hash, VulnerabilityRevision.bundle_id,
                            VulnerabilityRevision.import_id, VulnerabilityRevision.ingested_at,
                            VulnerabilityRevision.raw.is_not(None))
                     .where(VulnerabilityRevision.vulnerability_id == v.id)
                     .order_by(VulnerabilityRevision.revision.desc())).all()
    epss = s.get(EpssScore, v.cve_id)
    kev = s.get(KevEntry, v.cve_id)
    return {"cve_id": v.cve_id, "provider": "nvd", "source_record_id": v.cve_id,
            "revisions": [{"revision": r[0], "source_last_modified": r[1], "content_sha256": r[2], "bundle_id": r[3],
                           "import_id": r[4], "ingested_at": r[5], "raw_available": r[6]} for r in revs],
            "kev": None if kev is None else {"catalog_version": kev.catalog_version, "updated_at": kev.updated_at},
            "epss": None if epss is None else {"score_date": epss.score_date, "model_version": epss.model_version}}


@router.get("/{cve_id}/revisions/{revision}/raw")
def raw_revision(cve_id: str, revision: int, _: Principal = Depends(require("exposures.view")),
                 s: Session = Depends(get_session)):
    v = _get(s, cve_id)
    r = s.scalar(select(VulnerabilityRevision).where(VulnerabilityRevision.vulnerability_id == v.id,
                                                     VulnerabilityRevision.revision == revision))
    if r is None or r.raw is None:
        raise HTTPException(404, "raw record not available (revision unknown or pruned by retention)")
    return r.raw


@router.post("/{cve_id}/narrative")
def ai_narrative(cve_id: str, _: Principal = Depends(require("exposures.view")), s: Session = Depends(get_session)):
    """OPTIONAL analyst summary from an internal LLM. Input = the deterministic facts only; the output is
    labelled AI-generated and never stored as vulnerability truth."""
    name = settings.ai_features.narratives_profile
    if name not in settings.ai or not ai_providers.enabled(name):
        raise HTTPException(409, "AI narratives are disabled (ai profile disabled or not configured)")
    detail = vulnerability_detail(cve_id, _, s)
    facts = "\n".join(detail["why_it_matters"])
    prompt = (f"Write a concise analyst briefing (max 120 words) about {detail['cve_id']} for a security team. "
              f"Use ONLY these facts; do not add versions, exploits or numbers that are not listed.\n"
              f"Description: {detail['description'][:1500]}\nFacts:\n{facts}")
    try:
        text_out = ai_providers.chat([{"role": "user", "content": prompt}], profile=name)
    except ai_providers.AIError as exc:
        raise HTTPException(502, f"AI endpoint error: {exc}") from exc
    return {"label": "AI-generated summary - verify against the source facts", "profile": name, "text": text_out}

