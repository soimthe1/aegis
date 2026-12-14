"""
Software Identity Resolution Engine.

Raw observation (name, version, publisher, platform from the catalogue) -> canonical product + version,
with a confidence and the evidence behind it. Deterministic evidence only, strongest first:

  1. analyst decision on this observation (approved / rejected / ignored) - never overridden
  2. mapping rules (analyst rules, then built-in rules)        confidence = rule confidence
  3. exact alias (normalised name + publisher learnt from approvals)        0.97 / 0.93
  4. CPE index (vendor + product tokens equal a CPE product in the KB)     0.75  -> review
     product token alone, unique across vendors                            0.55  -> review
  5. nothing -> unmapped

Only results >= matching.auto_map_confidence are mapped automatically ("auto"); lower ones are
'needs_review' and do NOT take part in matching until an analyst approves them. Fuzzy string
similarity is never used to create a finding.
"""
from __future__ import annotations

import logging
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

import yaml
from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.config import settings
from app.models import (CpeProduct, SoftwareAlias, SoftwareMappingRule, SoftwareObservation, SoftwareProduct,
                        SoftwareVersion)
from app.software.normalize import normalize_name, normalize_publisher

log = logging.getLogger("app.software.identity")
BUILTIN_PATH = Path(__file__).with_name("builtin_catalog.yaml")
DECIDED = ("approved", "rejected", "ignored")

_LINUX_VERSION = re.compile(r"^(?:\d+:)?(?P<up>.+?)(?:-[^-]*)?$")   # epoch:upstream-release


def _now() -> datetime:
    return datetime.now(timezone.utc)


def clean_version(raw: str | None, source_type: str | None) -> str:
    v = (raw or "").strip()
    if source_type in ("dpkg", "rpm", "apk") and v:
        m = _LINUX_VERSION.match(v)
        if m:
            v = m.group("up")
            v = re.sub(r"[+~](dfsg|ds|really).*$", "", v)        # Debian repack suffixes (+dfsg, ~dfsg)
    return v


@dataclass
class Resolution:
    status: str                         # auto | needs_review | unmapped
    product_id: int | None = None
    version: str | None = None
    update: str = ""
    confidence: float | None = None
    method: str | None = None
    rule_id: int | None = None
    evidence: dict = field(default_factory=dict)


# ---------------------------------------------------------------------------------------------
# built-in catalogue
# ---------------------------------------------------------------------------------------------
@lru_cache(maxsize=1)
def builtin_catalog() -> list[dict]:
    return yaml.safe_load(BUILTIN_PATH.read_text(encoding="utf-8"))["products"]


def sync_builtin(session: Session) -> dict:
    """Create/refresh built-in products and rules. Analyst-created rows are never touched;
    a built-in rule an analyst disabled stays disabled."""
    created = updated = 0
    for item in builtin_catalog():
        part, vendor, product = item["cpe"].split(":")
        p = session.scalar(select(SoftwareProduct).where(SoftwareProduct.cpe_part == part,
                                                         SoftwareProduct.cpe_vendor == vendor,
                                                         SoftwareProduct.cpe_product == product))
        if p is None:
            p = SoftwareProduct(vendor=item["vendor"], product=item["product"], cpe_part=part, cpe_vendor=vendor,
                                cpe_product=product, product_type=item.get("type", "application"),
                                created_by="builtin")
            session.add(p)
            session.flush()
        for r in item.get("rules", []):
            rule = session.scalar(select(SoftwareMappingRule).where(SoftwareMappingRule.builtin_key == r["key"]))
            values = dict(name=f"Built-in: {item['vendor']} {item['product']}", name_pattern=r["name"],
                          publisher_pattern=r.get("publisher"), platform=r.get("platform"),
                          version_pattern=r.get("version"), version_source=r.get("version_source", "version"),
                          version_template=r.get("version_template"), update_template=r.get("update_template"),
                          product_id=p.id, priority=500, confidence=0.95, source="builtin")
            if rule is None:
                session.add(SoftwareMappingRule(builtin_key=r["key"], status="active", created_by="builtin", **values))
                created += 1
            else:
                for k, v in values.items():
                    if getattr(rule, k) != v:
                        setattr(rule, k, v)
                        updated += 1
    session.flush()
    return {"rules_created": created, "fields_updated": updated}


# ---------------------------------------------------------------------------------------------
# resolution
# ---------------------------------------------------------------------------------------------
class Resolver:
    """Holds compiled rules and lookups for a batch of observations."""

    def __init__(self, session: Session):
        self.session = session
        self.rules = []
        for rule in session.scalars(select(SoftwareMappingRule).where(SoftwareMappingRule.status == "active")
                                    .order_by(SoftwareMappingRule.priority, SoftwareMappingRule.id)):
            try:
                self.rules.append((rule, re.compile(rule.name_pattern),
                                   re.compile(rule.publisher_pattern) if rule.publisher_pattern else None,
                                   re.compile(rule.version_pattern) if rule.version_pattern else None))
            except re.error as exc:
                log.error("mapping rule has an invalid regex; skipped", extra={"rule_id": rule.id, "error": str(exc)})
        self.products = {p.id: p for p in session.scalars(select(SoftwareProduct))}
        self.auto = settings.matching.auto_map_confidence
        self.floor = settings.matching.review_floor_confidence

    def _rule(self, obs: SoftwareObservation) -> Resolution | None:
        platform = (obs.platform or "").lower()
        for rule, name_re, pub_re, ver_re in self.rules:
            if rule.platform and rule.platform.lower() != platform:
                continue
            nm = name_re.search(obs.name_norm)
            if not nm:
                continue
            if pub_re and not pub_re.search(obs.publisher_norm):
                continue
            groups = {f"n{i}": g or "" for i, g in enumerate(nm.groups(), 1)}
            cleaned = clean_version(obs.raw_version, obs.source_type)
            if ver_re:
                target = obs.raw_name if rule.version_source == "name" else (obs.raw_version or "")
                vm = ver_re.search(target)
                if not vm:
                    continue
                groups |= {f"v{i}": g or "" for i, g in enumerate(vm.groups(), 1)}
            try:
                version = (rule.version_template or "{version}").format(version=cleaned, **groups)
                update = (rule.update_template or "").format(version=cleaned, **groups)
            except (KeyError, IndexError) as exc:
                log.error("mapping rule template invalid", extra={"rule_id": rule.id, "error": str(exc)})
                continue
            return Resolution("auto", rule.product_id, version, update, rule.confidence, "rule", rule.id,
                              {"rule": {"id": rule.id, "name": rule.name, "source": rule.source,
                                        "pattern": rule.name_pattern}, "version_rule": rule.version_template})
        return None

    def _alias(self, obs: SoftwareObservation) -> Resolution | None:
        rows = self.session.scalars(select(SoftwareAlias).where(SoftwareAlias.name_norm == obs.name_norm,
                                                                SoftwareAlias.publisher_norm.in_(
                                                                    [obs.publisher_norm, ""]))).all()
        if not rows:
            return None
        exact = [a for a in rows if a.publisher_norm == obs.publisher_norm and a.publisher_norm]
        alias = exact[0] if exact else rows[0]
        confidence = 0.97 if exact else 0.93
        return Resolution("auto", alias.product_id, clean_version(obs.raw_version, obs.source_type), "", confidence,
                          "alias", None, {"alias": {"name": alias.name_norm, "publisher": alias.publisher_norm,
                                                    "source": alias.source}})

    def suggestions(self, obs: SoftwareObservation, limit: int = 5) -> list[dict]:
        """CPE-index candidates for review (never auto-mapped on their own)."""
        pub_words = obs.publisher_norm.split()
        name_words = obs.name_norm.split()
        vendors = {w for w in ["_".join(pub_words), *(pub_words[:1])] if w}
        stripped = [w for w in name_words if w not in pub_words] or name_words
        products = {p for p in {"_".join(stripped), "_".join(name_words), stripped[0] if stripped else ""} if p}
        if not products:
            return []
        out = []
        rows = self.session.execute(select(CpeProduct).where(CpeProduct.product.in_(products))
                                    .order_by(CpeProduct.cve_count.desc()).limit(25)).scalars().all()
        for row in rows:
            vendor_match = row.vendor in vendors or row.vendor.replace("_", " ") == obs.publisher_norm
            if vendor_match:
                conf = 0.75
                why = f"publisher '{obs.publisher_norm}' = CPE vendor '{row.vendor}', name = CPE product '{row.product}'"
            elif len({r.vendor for r in rows if r.product == row.product}) == 1:
                conf = 0.55
                why = f"name = CPE product '{row.product}' (only vendor in the knowledge base: '{row.vendor}'); publisher differs"
            else:
                conf = 0.40
                why = f"name = CPE product '{row.product}' but several vendors use it"
            if conf < self.floor:
                continue
            existing = next((p for p in self.products.values() if (p.cpe_part, p.cpe_vendor, p.cpe_product) ==
                             (row.part, row.vendor, row.product)), None)
            out.append({"cpe": f"cpe:2.3:{row.part}:{row.vendor}:{row.product}:*:*:*:*:*:*:*:*", "part": row.part,
                        "vendor": row.vendor, "product": row.product, "confidence": conf, "rationale": why,
                        "known_cves": row.cve_count, "product_id": existing.id if existing else None})
        out.sort(key=lambda c: (-c["confidence"], -c["known_cves"]))
        return out[:limit]

    def resolve(self, obs: SoftwareObservation) -> Resolution:
        for step in (self._rule, self._alias):
            res = step(obs)
            if res is not None:
                if not res.version:
                    res.status, res.confidence = "needs_review", min(res.confidence or 0, 0.6)
                    res.evidence["problem"] = "no version in the catalogue"
                return res
        cands = self.suggestions(obs)
        if cands:
            best = cands[0]
            return Resolution("needs_review", best["product_id"], clean_version(obs.raw_version, obs.source_type), "",
                              best["confidence"], "cpe_index", None, {"candidates": cands})
        return Resolution("unmapped", None, None, "", None, None, None, {"candidates": []})


def get_or_create_version(session: Session, product_id: int, version: str, update: str = "") -> SoftwareVersion:
    sv = session.scalar(select(SoftwareVersion).where(SoftwareVersion.product_id == product_id,
                                                      SoftwareVersion.version == version,
                                                      SoftwareVersion.cpe_update == (update or "")))
    if sv is None:
        sv = SoftwareVersion(product_id=product_id, version=version[:128], cpe_update=(update or "")[:128])
        session.add(sv)
        session.flush()
    return sv


def apply_resolution(session: Session, obs: SoftwareObservation, res: Resolution) -> tuple[int | None, int | None]:
    """Write a resolution onto an observation. Returns (old_sv_id, new_sv_id) for stream-B matching."""
    old = obs.software_version_id
    new = None
    if res.status == "auto" and res.product_id and res.version:
        new = get_or_create_version(session, res.product_id, res.version, res.update).id
    obs.software_version_id = new
    obs.resolution_status, obs.resolution_confidence = res.status, res.confidence
    obs.resolution_method, obs.resolution_rule_id = res.method, res.rule_id
    obs.resolution_evidence = res.evidence | ({"suggested_product_id": res.product_id, "suggested_version": res.version}
                                              if res.status == "needs_review" else {})
    obs.resolved_at = _now()
    return old, new


def resolve_observations(session: Session, observations: list[SoftwareObservation], *, force: bool = False) -> set[int]:
    """Resolve observations that are not analyst-decided. Returns software_version ids whose
    membership changed (old and new), for stream-B matching."""
    resolver = Resolver(session)
    touched: set[int] = set()
    for obs in observations:
        obs.name_norm = normalize_name(obs.raw_name)[:255]
        obs.publisher_norm = normalize_publisher(obs.publisher)[:255]
        if obs.resolution_status in DECIDED and not force:
            if obs.resolution_status == "ignored" and obs.ignored_until and obs.ignored_until < _now():
                pass                                   # ignore period over: resolve again
            else:
                continue
        res = resolver.resolve(obs)
        old, new = apply_resolution(session, obs, res)
        if res.method == "rule" and res.rule_id:
            session.execute(text("UPDATE software_mapping_rule SET hit_count = hit_count + 1 WHERE id = :id"),
                            {"id": res.rule_id})
        if old != new:
            touched |= {x for x in (old, new) if x}
    session.flush()
    return touched
