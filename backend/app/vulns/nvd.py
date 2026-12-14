"""
NVD CVE API 2.0 record -> normalised facts. Pure function, no database.

The raw record is kept verbatim (vulnerability_revision.raw); everything here is derived and can be
recomputed. Unsupported configuration logic is classified, never dropped (see docs/architecture.md
section 6).
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass, field
from datetime import datetime, timezone

from app.core import cpe as cpelib
from app.software.normalize import normalize_name, normalize_publisher

CVSS_KEYS = (("cvssMetricV40", "4.0"), ("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"), ("cvssMetricV2", "2.0"))
_VERSION_RANK = {"4.0": 0, "3.1": 1, "3.0": 2, "2.0": 3}


class RecordInvalid(ValueError):
    pass


def parse_nvd_ts(value: str | None) -> datetime | None:
    """NVD timestamps are UTC without offset ('2021-12-10T10:15:09.143')."""
    if not value:
        return None
    dt = datetime.fromisoformat(value.replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def severity_from_score(score: float | None) -> str:
    if score is None:
        return "unknown"
    if score == 0:
        return "none"
    if score < 4:
        return "low"
    if score < 7:
        return "medium"
    if score < 9:
        return "high"
    return "critical"


@dataclass
class Cvss:
    version: str
    source: str | None
    type: str | None
    base_score: float | None
    base_severity: str | None
    vector: str | None
    exploitability_score: float | None
    impact_score: float | None


@dataclass
class Match:
    node_index: int
    criteria: str
    match_criteria_id: str | None
    part: str
    vendor: str
    product: str
    version: str
    update: str
    target_sw: str
    version_start_including: str | None
    version_start_excluding: str | None
    version_end_including: str | None
    version_end_excluding: str | None


@dataclass
class Configuration:
    index: int
    operator: str
    shape: str                     # or | and_platform | unsupported
    reason: str | None
    platforms: list[str]
    matches: list[Match]           # vulnerable criteria only
    raw: dict


@dataclass
class Affected:
    source: str | None
    vendor: str
    product: str
    vendor_norm: str
    product_norm: str
    versions: list


@dataclass
class NormalizedCve:
    cve_id: str
    source_identifier: str | None
    vuln_status: str
    is_rejected: bool
    title: str | None
    description: str
    published: datetime | None
    last_modified: datetime
    cwe_ids: list[str]
    cvss: list[Cvss]
    primary: Cvss | None
    severity: str
    references: list[dict]
    configurations: list[Configuration]
    affected: list[Affected]
    content_hash: str
    applicability_status: str = field(default="not_analyzed")
    cisa: dict = field(default_factory=dict)


def content_hash(cve: dict) -> str:
    return hashlib.sha256(json.dumps(cve, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def _cvss(metrics: dict) -> list[Cvss]:
    out = []
    for key, version in CVSS_KEYS:
        for m in metrics.get(key) or []:
            data = m.get("cvssData") or {}
            score = data.get("baseScore")
            sev = data.get("baseSeverity") or m.get("baseSeverity")      # v2 keeps it outside cvssData
            out.append(Cvss(version, m.get("source"), m.get("type"), score, sev.lower() if sev else None,
                            data.get("vectorString"), m.get("exploitabilityScore"), m.get("impactScore")))
    return out


def choose_primary(metrics: list[Cvss]) -> Cvss | None:
    """NVD 'Primary' scores first, then newest CVSS version; Secondary (CNA) scores only as fallback."""
    scored = [m for m in metrics if m.base_score is not None]
    if not scored:
        return None
    return sorted(scored, key=lambda m: (0 if m.type == "Primary" else 1, _VERSION_RANK.get(m.version, 9)))[0]


def _match(node_index: int, raw: dict) -> Match:
    parsed = cpelib.parse(raw["criteria"])
    return Match(node_index, raw["criteria"], raw.get("matchCriteriaId"), parsed.part, parsed.vendor, parsed.product,
                 parsed.version, parsed.update, parsed.target_sw, raw.get("versionStartIncluding"),
                 raw.get("versionStartExcluding"), raw.get("versionEndIncluding"), raw.get("versionEndExcluding"))


def classify_configuration(index: int, config: dict) -> Configuration:
    operator = (config.get("operator") or "OR").upper()
    nodes = config.get("nodes") or []
    if config.get("negate"):
        return Configuration(index, operator, "unsupported", "negated configuration", [], [], config)
    reason = None
    for node in nodes:
        if node.get("negate"):
            reason = "negated node"
        elif "children" in node:
            reason = "nested nodes"
        elif (node.get("operator") or "OR").upper() != "OR" and len(node.get("cpeMatch") or []) > 1:
            reason = "AND inside a node"
    matches: list[Match] = []
    platforms: list[str] = []
    vulnerable_nodes = 0
    try:
        for ni, node in enumerate(nodes):
            node_vuln = False
            for raw in node.get("cpeMatch") or []:
                if raw.get("vulnerable"):
                    matches.append(_match(ni, raw))
                    node_vuln = True
                else:
                    platforms.append(raw["criteria"])
            vulnerable_nodes += node_vuln
    except (cpelib.CpeError, KeyError) as exc:
        return Configuration(index, operator, "unsupported", f"unparsable criteria: {exc}", [], [], config)
    if reason:
        return Configuration(index, operator, "unsupported", reason, platforms, matches, config)
    if operator == "OR" or len(nodes) <= 1:
        return Configuration(index, operator, "or", None, [], matches, config)
    if vulnerable_nodes == 1:
        return Configuration(index, operator, "and_platform", None, platforms, matches, config)
    return Configuration(index, operator, "unsupported", "several vulnerable nodes joined by AND", platforms,
                         matches, config)


def _affected(cve: dict) -> list[Affected]:
    out = []
    for block in cve.get("affected") or []:
        for item in block.get("affectedData") or []:
            vendor = item.get("vendor") or ""
            product = item.get("product") or item.get("packageName") or ""
            if not product or product.lower() in ("n/a", "unknown"):
                continue
            if vendor.lower() in ("n/a", "unknown"):
                vendor = ""
            out.append(Affected(block.get("source"), vendor, product, normalize_publisher(vendor),
                                normalize_name(product), item.get("versions") or []))
    return out


def normalize(record: dict) -> NormalizedCve:
    try:
        cve = record["cve"]
        cve_id = cve["id"]
        last_modified = parse_nvd_ts(cve["lastModified"])
        status = cve["vulnStatus"]
    except (KeyError, TypeError, ValueError) as exc:
        raise RecordInvalid(f"NVD record lacks required field: {exc}") from exc
    if not isinstance(cve_id, str) or not cve_id.startswith("CVE-"):
        raise RecordInvalid(f"not a CVE id: {cve_id!r}")
    descriptions = cve.get("descriptions") or []
    description = next((d["value"] for d in descriptions if d.get("lang") == "en"),
                       descriptions[0]["value"] if descriptions else "")
    cwes: list[str] = []
    for w in cve.get("weaknesses") or []:
        for d in w.get("description") or []:
            value = d.get("value")
            if value and value not in cwes:
                cwes.append(value)
    metrics = _cvss(cve.get("metrics") or {})
    primary = choose_primary(metrics)
    try:
        configurations = [classify_configuration(i, c) for i, c in enumerate(cve.get("configurations") or [])]
    except (TypeError, AttributeError) as exc:
        raise RecordInvalid(f"{cve_id}: configurations malformed: {exc}") from exc
    if not configurations:
        applicability = "not_analyzed"
    elif any(c.shape == "unsupported" for c in configurations):
        applicability = "partial"
    else:
        applicability = "analyzed"
    severity = (primary.base_severity if primary and primary.base_severity else
                severity_from_score(primary.base_score if primary else None))
    references = [{"url": r["url"], "source": r.get("source"), "tags": r.get("tags") or []}
                  for r in cve.get("references") or [] if r.get("url")]
    cisa = {k: cve[k] for k in ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName")
            if k in cve}
    return NormalizedCve(
        cve_id=cve_id, source_identifier=cve.get("sourceIdentifier"), vuln_status=status,
        is_rejected=status == "Rejected", title=cve.get("cisaVulnerabilityName"), description=description,
        published=parse_nvd_ts(cve.get("published")), last_modified=last_modified, cwe_ids=cwes, cvss=metrics,
        primary=primary, severity=severity if severity in ("critical", "high", "medium", "low", "none") else "unknown",
        references=references, configurations=configurations, affected=_affected(cve),
        content_hash=content_hash(cve), applicability_status=applicability, cisa=cisa)


def summarize_change(old: NormalizedCve | None, new: NormalizedCve) -> dict:
    """What changed between two revisions, for the vulnerability timeline."""
    if old is None:
        return {"kind": "published" if not new.is_rejected else "rejected"}
    changes: dict = {"kind": "modified"}
    if old.vuln_status != new.vuln_status:
        changes["status"] = [old.vuln_status, new.vuln_status]
    o, n = old.primary, new.primary
    if (o and o.base_score) != (n and n.base_score) or (o and o.version) != (n and n.version):
        changes["cvss"] = [f"{o.version} {o.base_score}" if o else None, f"{n.version} {n.base_score}" if n else None]

    def ranges(c: NormalizedCve):
        return sorted({(m.criteria, m.version_start_including, m.version_start_excluding, m.version_end_including,
                        m.version_end_excluding) for cfg in c.configurations for m in cfg.matches}, key=str)
    if ranges(old) != ranges(new):
        changes["applicability"] = {"before": len(ranges(old)), "after": len(ranges(new))}
    if old.description != new.description:
        changes["description"] = True
    if new.is_rejected and not old.is_rejected:
        changes["kind"] = "rejected"
    if sorted(r["url"] for r in old.references) != sorted(r["url"] for r in new.references):
        changes["references"] = [len(old.references), len(new.references)]
    return changes
