"""
The matching engine. ONE evaluation path for every trigger (docs/architecture.md section 6):

  rematch(vuln_ids=..., sv_ids=None)   stream A  new / modified / rejected CVEs
  rematch(vuln_ids=None, sv_ids=...)   stream B  new / changed / removed software versions, mapping changes
  rematch(vuln_ids=None, sv_ids=None)  full reconciliation of the catalogue against the knowledge base

Narrowing: work is done per canonical product; only CPE criteria with the product's
(part, vendor, product) are loaded (index ix_cpe_match_pvp). Never N x M.

A software version takes part when at least one observation mapped to it is resolved with high
confidence or approved by an analyst, and that observation is installed on a present asset.
Matching runs once per software version; the exposure is then propagated to its assets.
"""
from __future__ import annotations

import hashlib
import json
import logging
from collections import defaultdict
from dataclasses import dataclass, field
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.core.cpe import make as make_cpe
from app.db import session_scope
from app.matching.applicability import Criterion, Outcome, evaluate
from app.models import (ApplicabilityReview, Exposure, ExposureEvent, SoftwareAlias, SoftwareProduct,
                        SoftwareVersion, Vulnerability, VulnerabilityChange)
from app.risk.engine import score_exposures
from app.software.normalize import normalize_name, normalize_publisher

log = logging.getLogger("app.matching")

LOCK_MATCH = 7_401_002
PRODUCT_CHUNK = 25
FULL_SCOPE_THRESHOLD = 20_000          # a bigger change set (baseline) is processed as a full pass
MAPPED = ("auto", "approved")


def _now() -> datetime:
    return datetime.now(timezone.utc)


@dataclass
class Stats:
    products: int = 0
    versions: int = 0
    pairs_evaluated: int = 0
    created: int = 0
    reopened: int = 0
    resolved: int = 0
    changed: int = 0
    reviews_opened: int = 0
    reviews_obsoleted: int = 0
    drift: list = field(default_factory=list)
    touched_exposures: set = field(default_factory=set)

    def as_dict(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if k not in ("touched_exposures", "drift")} | {
            "drift_samples": len(self.drift)}


@dataclass
class Cause:
    type: str                     # bundle | swip | reconciliation | analyst | system
    ref: str | None = None
    collect_drift: bool = False


# ---------------------------------------------------------------------------------------------
# data loading
# ---------------------------------------------------------------------------------------------
def _version_rows(s: Session, product_ids: list[int]) -> dict[int, dict]:
    """All versions of the products, with participation and mapping confidence."""
    rows = s.execute(text("""
        SELECT sv.id, sv.product_id, sv.version, sv.cpe_update,
               EXISTS (SELECT 1 FROM software_observation o JOIN installation i ON i.observation_id = o.id
                       JOIN asset a ON a.id = i.asset_id
                       WHERE o.software_version_id = sv.id AND o.resolution_status IN ('auto', 'approved')
                         AND o.present AND i.present AND a.present) AS participating,
               (SELECT max(o.resolution_confidence) FROM software_observation o
                 WHERE o.software_version_id = sv.id AND o.resolution_status IN ('auto', 'approved')) AS confidence,
               ARRAY(SELECT DISTINCT lower(o.platform) FROM software_observation o
                      WHERE o.software_version_id = sv.id AND o.resolution_status IN ('auto', 'approved')
                        AND o.platform IS NOT NULL) AS platforms,
               COALESCE((SELECT bool_and(o.source_type IN ('dpkg', 'rpm', 'apk')) FROM software_observation o
                          WHERE o.software_version_id = sv.id AND o.resolution_status IN ('auto', 'approved')), false)
                 AS distro_packaged
        FROM software_version sv WHERE sv.product_id = ANY(:pids)"""), {"pids": product_ids}).mappings().all()
    return {r["id"]: dict(r) for r in rows}


def _criteria(s: Session, product: SoftwareProduct, vuln_ids: set[int] | None) -> dict[int, list[Criterion]]:
    if not product.cpe_part:
        return {}
    params = {"part": product.cpe_part, "vendor": product.cpe_vendor, "product": product.cpe_product}
    vfilter = ""
    if vuln_ids is not None:
        vfilter = "AND m.vulnerability_id = ANY(:vids)"
        params["vids"] = list(vuln_ids)
    rows = s.execute(text(f"""
        SELECT m.id, m.vulnerability_id, m.configuration_id, c.config_index, c.shape, c.unsupported_reason,
               c.platforms, m.criteria, m.version, m.update, m.target_sw, m.version_start_including, m.version_start_excluding,
               m.version_end_including, m.version_end_excluding
        FROM cpe_match m JOIN affected_configuration c ON c.id = m.configuration_id
        JOIN vulnerability v ON v.id = m.vulnerability_id
        WHERE m.part = :part AND m.vendor = :vendor AND m.product = :product AND NOT v.is_rejected {vfilter}"""),
        params).all()
    out: dict[int, list[Criterion]] = defaultdict(list)
    for r in rows:
        out[r.vulnerability_id].append(Criterion(
            id=r.id, vulnerability_id=r.vulnerability_id, configuration_id=r.configuration_id,
            config_index=r.config_index, shape=r.shape, unsupported_reason=r.unsupported_reason,
            platforms=tuple(r.platforms or []), criteria=r.criteria, version=r.version, update=r.update,
            target_sw=r.target_sw,
            start_including=r.version_start_including, start_excluding=r.version_start_excluding,
            end_including=r.version_end_including, end_excluding=r.version_end_excluding))
    return out


def _product_name_keys(s: Session, product: SoftwareProduct) -> tuple[set[str], set[str]]:
    """Normalised product names and vendor names used to recognise CNA 'affected' entries."""
    names = {normalize_name(product.product), normalize_name(f"{product.vendor} {product.product}")}
    vendors = {normalize_publisher(product.vendor)}
    if product.cpe_product:
        names.add(normalize_name(product.cpe_product.replace("_", " ")))
    if product.cpe_vendor:
        vendors.add(normalize_publisher(product.cpe_vendor.replace("_", " ")))
    for alias in s.scalars(select(SoftwareAlias).where(SoftwareAlias.product_id == product.id)):
        names.add(alias.name_norm)
        if alias.publisher_norm:
            vendors.add(alias.publisher_norm)
    return {n for n in names if n}, {v for v in vendors if v}


def _not_analyzed_candidates(s: Session, product: SoftwareProduct, vuln_ids: set[int] | None) -> dict[int, list]:
    """CVEs without NVD configurations whose CNA data names this product (vendor must agree when given)."""
    names, vendors = _product_name_keys(s, product)
    params: dict = {"names": list(names)}
    vfilter = ""
    if vuln_ids is not None:
        vfilter = "AND v.id = ANY(:vids)"
        params["vids"] = list(vuln_ids)
    rows = s.execute(text(f"""
        SELECT v.id, a.vendor, a.product, a.vendor_norm, a.versions, a.source
        FROM cna_affected a JOIN vulnerability v ON v.id = a.vulnerability_id
        WHERE a.product_norm = ANY(:names) AND v.applicability_status = 'not_analyzed' AND NOT v.is_rejected {vfilter}"""),
        params).all()
    out: dict[int, list] = defaultdict(list)
    for r in rows:
        if r.vendor_norm and r.vendor_norm not in vendors:
            continue
        out[r.id].append({"vendor": r.vendor, "product": r.product, "source": r.source,
                          "versions": (r.versions or [])[:10]})
    return out


# ---------------------------------------------------------------------------------------------
# evidence
# ---------------------------------------------------------------------------------------------
def _observations(s: Session, sv_ids: list[int]) -> dict[int, list[dict]]:
    rows = s.execute(text("""
        SELECT software_version_id, swip_software_id, raw_name, raw_version, publisher, resolution_method,
               resolution_confidence, resolution_status
        FROM software_observation WHERE software_version_id = ANY(:ids) AND resolution_status IN ('auto','approved')
        ORDER BY asset_count DESC"""), {"ids": sv_ids}).mappings().all()
    out: dict[int, list[dict]] = defaultdict(list)
    for r in rows:
        if len(out[r["software_version_id"]]) < 5:
            out[r["software_version_id"]].append({k: r[k] for k in r if k != "software_version_id"})
    return out


def _evidence(product: SoftwareProduct, sv: dict, outcome: Outcome, vuln, observations: list[dict]) -> dict:
    matched = []
    for r in outcome.results[:8]:
        c = r.criterion
        matched.append({"criteria": c.criteria, "level": r.level, "note": r.note, "range": c.range_text(),
                        "version_start_including": c.start_including, "version_start_excluding": c.start_excluding,
                        "version_end_including": c.end_including, "version_end_excluding": c.end_excluding,
                        "configuration_index": c.config_index, "configuration_shape": c.shape,
                        "platforms": list(c.platforms[:5])})
    return {
        "observed": observations,
        "canonical": {"vendor": product.vendor, "product": product.product, "version": sv["version"],
                      "update": sv["cpe_update"] or None,
                      "cpe": make_cpe(product.cpe_part, product.cpe_vendor, product.cpe_product, sv["version"])
                      if product.cpe_part else None},
        "mapping_confidence": sv["confidence"],
        "matched": matched,
        "vulnerability": {"cve_id": vuln.cve_id, "revision": vuln.revision_count,
                          "revision_id": vuln.current_revision_id, "source_last_modified": vuln.last_modified,
                          "vuln_status": vuln.vuln_status},
        "source": {"provider": "nvd", "record": vuln.cve_id},
    }


DISTRO_NOTE = ("distribution package: the distributor may have backported the fix without changing the upstream "
               "version; distribution advisories are not imported yet - verify before remediation")


def distro_conditional(outcome: Outcome) -> Outcome:
    """Upstream ranges applied to dpkg/rpm versions cannot see distro backports: say so (conditional)."""
    from app.matching.applicability import CriterionResult
    return Outcome("conditional", [CriterionResult("conditional" if r.level == "confirmed" else r.level,
                                                   f"{r.note}; {DISTRO_NOTE}" if r.level == "confirmed" else r.note,
                                                   r.criterion) for r in outcome.results])


def _fingerprint(level: str, outcome: Outcome) -> str:
    key = [level] + sorted(r.criterion.criteria + "|" + r.criterion.range_text() + "|" + r.level
                           for r in outcome.results)
    return hashlib.sha256(json.dumps(key).encode()).hexdigest()[:16]


def _event(s: Session, x: Exposure, event: str, cause: Cause, **details) -> None:
    s.add(ExposureEvent(exposure_id=x.id, event=event, cause_type=cause.type, cause_ref=cause.ref,
                        details=json.loads(json.dumps(details, default=str))))


# ---------------------------------------------------------------------------------------------
# applying outcomes
# ---------------------------------------------------------------------------------------------
def _apply_product(s: Session, product: SoftwareProduct, versions: dict[int, dict], vuln_ids: set[int] | None,
                   cause: Cause, st: Stats) -> None:
    sv_ids = list(versions)
    if not sv_ids:
        return
    criteria = _criteria(s, product, vuln_ids)
    candidates_na = _not_analyzed_candidates(s, product, vuln_ids)
    q = select(Exposure).where(Exposure.software_version_id.in_(sv_ids))
    if vuln_ids is not None:
        q = q.where(Exposure.vulnerability_id.in_(vuln_ids))
    exposures = {(x.vulnerability_id, x.software_version_id): x for x in s.scalars(q)}
    rq = select(ApplicabilityReview).where(ApplicabilityReview.software_version_id.in_(sv_ids))
    if vuln_ids is not None:
        rq = rq.where(ApplicabilityReview.vulnerability_id.in_(vuln_ids))
    reviews = {(r.kind, r.vulnerability_id, r.software_version_id): r for r in s.scalars(rq)}
    all_vulns = set(criteria) | set(candidates_na) | {k[0] for k in exposures} | {k[1] for k in reviews}
    if not all_vulns:
        return
    vulns = {v.id: v for v in s.scalars(select(Vulnerability).where(Vulnerability.id.in_(all_vulns)))}
    observations = _observations(s, sv_ids)
    st.products += 1
    st.versions += len(sv_ids)

    for sv_id, sv in versions.items():
        participating = sv["participating"] and bool(product.cpe_part)
        pair_vulns = set(criteria) | set(candidates_na) | {v for (v, x) in exposures if x == sv_id} | {
            v for (_, v, x) in reviews if x == sv_id}
        for vid in pair_vulns:
            vuln = vulns.get(vid)
            if vuln is None:
                continue
            st.pairs_evaluated += 1
            outcome = None
            if participating and not vuln.is_rejected and vid in criteria:
                outcome = evaluate(sv["version"], sv["cpe_update"] or "", product.version_scheme, criteria[vid],
                                   frozenset(sv["platforms"] or []))
                if outcome and outcome.level == "confirmed" and sv["distro_packaged"]:
                    outcome = distro_conditional(outcome)
            x = exposures.get((vid, sv_id))
            unsupported = reviews.get(("unsupported_configuration", vid, sv_id))
            not_analyzed = reviews.get(("not_analyzed", vid, sv_id))

            if outcome and outcome.level in ("confirmed", "conditional"):
                evidence = _evidence(product, sv, outcome, vuln, observations.get(sv_id, []))
                fp = _fingerprint(outcome.level, outcome)
                confidence = round(min(sv["confidence"] or 0.0, 1.0) * (1.0 if outcome.level == "confirmed" else 0.7), 3)
                evidence["fingerprint"] = fp
                if x is None:
                    x = Exposure(vulnerability_id=vid, software_version_id=sv_id, status="open",
                                 match_status=outcome.level, confidence=confidence, evidence=evidence,
                                 vulnerability_revision_id=vuln.current_revision_id,
                                 first_unaffected_version=outcome.first_unaffected_version)
                    s.add(x)
                    s.flush()
                    exposures[(vid, sv_id)] = x
                    _event(s, x, "detected", cause, match_status=outcome.level,
                           matched=[m["criteria"] + " " + m["range"] for m in evidence["matched"][:3]])
                    st.created += 1
                    if cause.collect_drift and len(st.drift) < 200:
                        st.drift.append({"change": "created", "cve": vuln.cve_id, "software_version_id": sv_id})
                else:
                    was_open, old_fp = x.status == "open", (x.evidence or {}).get("fingerprint")
                    if x.match_status == "analyst_confirmed" and was_open:
                        x.evidence = {**evidence, "analyst_confirmed": (x.evidence or {}).get("analyst_confirmed")}
                    else:
                        if not was_open:
                            x.status, x.resolved_at, x.resolution_reason = "open", None, None
                            x.reopened_count += 1
                            _event(s, x, "reopened", cause, match_status=outcome.level)
                            st.reopened += 1
                            if cause.collect_drift and len(st.drift) < 200:
                                st.drift.append({"change": "reopened", "cve": vuln.cve_id, "software_version_id": sv_id})
                        elif old_fp != fp:
                            _event(s, x, "applicability_changed", cause, before=x.match_status, after=outcome.level,
                                   matched=[m["criteria"] + " " + m["range"] for m in evidence["matched"][:3]])
                            st.changed += 1
                            if cause.collect_drift and len(st.drift) < 200:
                                st.drift.append({"change": "changed", "cve": vuln.cve_id, "software_version_id": sv_id})
                        x.match_status, x.evidence, x.confidence = outcome.level, evidence, confidence
                    x.vulnerability_revision_id = vuln.current_revision_id
                    x.first_unaffected_version = outcome.first_unaffected_version
                x.last_evaluated_at = _now()
                st.touched_exposures.add(x.id)
                if unsupported and unsupported.status == "open" and outcome.level == "confirmed":
                    pass                                   # another configuration still needs a human; keep it
            else:
                if x is not None and x.status == "open":
                    keep = (x.match_status == "analyst_confirmed" and participating and not vuln.is_rejected)
                    if not keep:
                        reason = ("vulnerability_rejected" if vuln.is_rejected else
                                  "software_not_present" if not participating else
                                  "needs_review" if outcome else "no_longer_applicable")
                        x.status, x.resolved_at, x.resolution_reason = "resolved", _now(), reason
                        x.last_evaluated_at = _now()
                        _event(s, x, "resolved", cause, reason=reason)
                        st.resolved += 1
                        st.touched_exposures.add(x.id)
                        if cause.collect_drift and len(st.drift) < 200:
                            st.drift.append({"change": "resolved", "cve": vuln.cve_id, "software_version_id": sv_id,
                                             "reason": reason})
                if outcome and outcome.level == "review" and participating:
                    detail = {"cve_id": vuln.cve_id, "revision_id": vuln.current_revision_id,
                              "reasons": [r.note for r in outcome.results[:5]],
                              "criteria": [r.criterion.criteria for r in outcome.results[:5]],
                              "version": sv["version"]}
                    _upsert_review(s, reviews, "unsupported_configuration", vid, sv_id, detail, vuln, st)
                elif unsupported and unsupported.status == "open":
                    unsupported.status, unsupported.updated_at = "obsolete", _now()
                    st.reviews_obsoleted += 1

            # CNA-only (not yet analysed by NVD) candidates
            if participating and vid in candidates_na and not vuln.is_rejected:
                detail = {"cve_id": vuln.cve_id, "revision_id": vuln.current_revision_id, "cna": candidates_na[vid][:5],
                          "version": sv["version"], "note": "NVD has not analysed this CVE yet; the CNA names this "
                          "product. Versions in CNA data are not evaluated automatically."}
                _upsert_review(s, reviews, "not_analyzed", vid, sv_id, detail, vuln, st)
            elif not_analyzed and not_analyzed.status == "open":
                not_analyzed.status, not_analyzed.updated_at = "obsolete", _now()
                st.reviews_obsoleted += 1


def _upsert_review(s: Session, reviews: dict, kind: str, vid: int, sv_id: int, detail: dict, vuln, st: Stats) -> None:
    r = reviews.get((kind, vid, sv_id))
    if r is None:
        r = ApplicabilityReview(kind=kind, vulnerability_id=vid, software_version_id=sv_id, status="open",
                                detail=detail)
        s.add(r)
        reviews[(kind, vid, sv_id)] = r
        st.reviews_opened += 1
        return
    revision_changed = (r.detail or {}).get("revision_id") != vuln.current_revision_id
    if r.status == "obsolete" or (r.status == "dismissed" and revision_changed):
        r.status, r.decided_by, r.decided_at = "open", None, None
        st.reviews_opened += 1
    if r.status == "open":
        r.detail, r.updated_at = detail, _now()


# ---------------------------------------------------------------------------------------------
# asset propagation
# ---------------------------------------------------------------------------------------------
def refresh_counts(s: Session, sv_ids: list[int]) -> None:
    """Propagate: per software version count present installations on present assets."""
    if not sv_ids:
        return
    s.execute(text("""
        WITH c AS (
            SELECT o.software_version_id AS sv, count(DISTINCT i.asset_id) AS n,
                   count(DISTINCT i.asset_id) FILTER (WHERE a.asset_type = 'server') AS servers,
                   count(DISTINCT i.asset_id) FILTER (WHERE a.asset_type = 'workstation') AS workstations,
                   max(CASE a.criticality WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2
                                          WHEN 'low' THEN 1 END) AS crit
            FROM installation i JOIN software_observation o ON o.id = i.observation_id
            JOIN asset a ON a.id = i.asset_id
            WHERE i.present AND a.present AND o.present AND o.resolution_status IN ('auto', 'approved')
              AND o.software_version_id = ANY(:ids)
            GROUP BY o.software_version_id)
        UPDATE exposure x SET asset_count = COALESCE(c.n, 0), server_count = COALESCE(c.servers, 0),
               workstation_count = COALESCE(c.workstations, 0),
               max_asset_criticality = CASE c.crit WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium'
                                                   WHEN 1 THEN 'low' END
        FROM (SELECT unnest(CAST(:ids AS bigint[])) AS sv) q LEFT JOIN c ON c.sv = q.sv
        WHERE x.software_version_id = q.sv
          AND (x.asset_count, x.server_count, x.workstation_count, x.max_asset_criticality)
              IS DISTINCT FROM (COALESCE(c.n, 0), COALESCE(c.servers, 0), COALESCE(c.workstations, 0),
                                CASE c.crit WHEN 4 THEN 'critical' WHEN 3 THEN 'high' WHEN 2 THEN 'medium'
                                            WHEN 1 THEN 'low' END)"""), {"ids": sv_ids})


# ---------------------------------------------------------------------------------------------
# entry points
# ---------------------------------------------------------------------------------------------
def _products_for_scope(s: Session, vuln_ids: set[int] | None, sv_ids: set[int] | None) -> list[int]:
    if sv_ids is not None:
        return s.scalars(select(SoftwareVersion.product_id).where(SoftwareVersion.id.in_(sv_ids)).distinct()).all()
    if vuln_ids is not None:
        ids = list(vuln_ids)
        return s.scalars(text("""
            SELECT p.id FROM software_product p
            WHERE EXISTS (SELECT 1 FROM cpe_match m WHERE m.part = p.cpe_part AND m.vendor = p.cpe_vendor
                          AND m.product = p.cpe_product AND m.vulnerability_id = ANY(:ids))
            UNION SELECT sv.product_id FROM exposure x JOIN software_version sv ON sv.id = x.software_version_id
                  WHERE x.vulnerability_id = ANY(:ids)
            UNION SELECT sv.product_id FROM applicability_review r JOIN software_version sv ON sv.id = r.software_version_id
                  WHERE r.vulnerability_id = ANY(:ids)
            UNION SELECT DISTINCT sv.product_id FROM software_version sv
                  WHERE EXISTS (SELECT 1 FROM vulnerability v WHERE v.id = ANY(:ids) AND v.applicability_status = 'not_analyzed')
        """), {"ids": ids}).all()
    return s.scalars(select(SoftwareProduct.id).order_by(SoftwareProduct.id)).all()


def rematch(*, vuln_ids: set[int] | None = None, sv_ids: set[int] | None = None, cause: Cause) -> Stats:
    st = Stats()
    with session_scope() as s:
        product_ids = list(_products_for_scope(s, vuln_ids, sv_ids))
    for start in range(0, len(product_ids), PRODUCT_CHUNK):
        chunk = product_ids[start:start + PRODUCT_CHUNK]
        with session_scope() as s:
            s.execute(text("SELECT pg_advisory_xact_lock(:k)"), {"k": LOCK_MATCH})
            versions = _version_rows(s, chunk)
            by_product: dict[int, dict[int, dict]] = defaultdict(dict)
            for sv_id, row in versions.items():
                if sv_ids is None or sv_id in sv_ids:
                    by_product[row["product_id"]][sv_id] = row
            touched_before = set(st.touched_exposures)
            for product in s.scalars(select(SoftwareProduct).where(SoftwareProduct.id.in_(chunk))):
                _apply_product(s, product, by_product.get(product.id, {}), vuln_ids, cause, st)
            s.flush()
            chunk_svs = [sv for p in by_product.values() for sv in p]
            refresh_counts(s, chunk_svs)
            s.execute(text("UPDATE software_version SET last_matched_at = now() WHERE id = ANY(:ids)"),
                      {"ids": chunk_svs})
            s.flush()
            new_touched = list(st.touched_exposures - touched_before)
            # counts may have changed for untouched exposures too: rescore every exposure of these versions
            ids = s.scalars(select(Exposure.id).where(Exposure.software_version_id.in_(chunk_svs))).all() if chunk_svs else []
            score_exposures(s, list(set(ids) | set(new_touched)))
    log.info("rematch finished", extra={"cause": cause.type, "ref": cause.ref, "stats": st.as_dict()})
    return st


def rematch_for_import(import_id: int, actor: str) -> dict:
    """Stream A after a bundle merge."""
    with session_scope() as s:
        ids = set(s.scalars(select(VulnerabilityChange.vulnerability_id).where(
            VulnerabilityChange.import_id == import_id,
            VulnerabilityChange.kind.in_(("new", "modified", "rejected")))).all())
    if not ids:
        return {"changed_vulnerabilities": 0, "pairs_evaluated": 0}
    scope = None if len(ids) > FULL_SCOPE_THRESHOLD else ids
    st = rematch(vuln_ids=scope, cause=Cause("bundle", str(import_id)))
    return {"changed_vulnerabilities": len(ids), "full_pass": scope is None, **st.as_dict()}


def rematch_versions(sv_ids: set[int], cause: Cause) -> Stats:
    """Stream B: new/changed/removed software versions or mapping changes."""
    return rematch(sv_ids=set(sv_ids), cause=cause)
