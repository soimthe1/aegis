"""
Software Mapping Review: analyst decisions on uncertain identities. Every action is recorded in
mapping_decision and audit_event; approvals teach the resolver (alias), rules generalise.
Uncertainty is never hidden: the candidate list, confidence and rationale come back with each item.
"""
from __future__ import annotations

import re
from datetime import datetime, timezone

from sqlalchemy import or_, select
from sqlalchemy.orm import Session

from app import audit
from app.core import cpe as cpelib
from app.core.versions import is_version
from app.models import (MappingDecision, SoftwareAlias, SoftwareMappingRule, SoftwareObservation, SoftwareProduct,
                        SoftwareVersion)
from app.software.identity import Resolver, clean_version, get_or_create_version, resolve_observations


class ReviewError(ValueError):
    pass


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _snap(obs: SoftwareObservation) -> dict:
    return {"status": obs.resolution_status, "software_version_id": obs.software_version_id,
            "confidence": obs.resolution_confidence, "method": obs.resolution_method}


def product_for(session: Session, *, product_id: int | None = None, cpe: str | None = None,
                vendor: str | None = None, product: str | None = None, actor: str = "system") -> SoftwareProduct:
    if product_id:
        p = session.get(SoftwareProduct, product_id)
        if p is None:
            raise ReviewError(f"product {product_id} not found")
        return p
    if not cpe:
        raise ReviewError("give an existing product or a CPE (part:vendor:product)")
    text = cpe.strip()
    if text.startswith("cpe:2.3:"):
        parsed = cpelib.parse(text if text.count(":") >= 12 else text + ":*" * (12 - text.count(":")))
        part, cv, cp = parsed.part, parsed.vendor, parsed.product
    else:
        bits = text.split(":")
        if len(bits) != 3 or bits[0] not in ("a", "o", "h"):
            raise ReviewError("CPE must be cpe:2.3:<part>:<vendor>:<product>... or <part>:<vendor>:<product>")
        part, cv, cp = bits[0], cpelib.unescape(bits[1]), cpelib.unescape(bits[2])
    if part not in ("a", "o", "h") or not cv or not cp or "*" in (cv, cp):
        raise ReviewError("CPE part/vendor/product must be concrete values")
    p = session.scalar(select(SoftwareProduct).where(SoftwareProduct.cpe_part == part, SoftwareProduct.cpe_vendor == cv,
                                                     SoftwareProduct.cpe_product == cp))
    if p is None:
        def pretty(given: str | None, token: str) -> str:
            # a display name that is just the raw CPE token ("microsoft", ".net_framework") gets prettified
            if given and given.strip() and given.strip().lower() != token:
                return given.strip()
            return " ".join(w if w.startswith(".") or not w[:1].isalpha() else w[:1].upper() + w[1:]
                            for w in token.replace("_", " ").split())
        p = SoftwareProduct(vendor=pretty(vendor, cv), product=pretty(product, cp),
                            cpe_part=part, cpe_vendor=cv, cpe_product=cp,
                            product_type="operating_system" if part == "o" else "application", created_by=actor)
        session.add(p)
        session.flush()
        audit.record(session, actor=actor, action="software_product.created", entity_type="software_product",
                     entity_id=p.id, after={"cpe": f"{part}:{cv}:{cp}", "vendor": p.vendor, "product": p.product})
    return p


def approve(session: Session, obs_id: int, *, actor: str, product_id: int | None = None, cpe: str | None = None,
            vendor: str | None = None, product: str | None = None, version: str | None = None, update: str = "",
            notes: str | None = None, learn_alias: bool = True) -> tuple[int | None, int]:
    """Approve (or modify) a mapping. Returns (old software_version_id, new software_version_id)."""
    obs = session.get(SoftwareObservation, obs_id)
    if obs is None:
        raise ReviewError("observation not found")
    before = _snap(obs)
    p = product_for(session, product_id=product_id, cpe=cpe, vendor=vendor, product=product, actor=actor)
    v = (version or clean_version(obs.raw_version, obs.source_type) or "").strip()
    if not v:
        raise ReviewError("a version is required (the catalogue has none); enter the canonical version")
    if not is_version(v):
        raise ReviewError(f"{v!r} is not a comparable version")
    sv = get_or_create_version(session, p.id, v, update or "")
    suggested = (obs.resolution_evidence or {}).get("suggested_product_id")
    action = "approve" if (suggested in (None, p.id)) else "modify"
    old = obs.software_version_id
    obs.software_version_id, obs.resolution_status, obs.resolution_confidence = sv.id, "approved", 1.0
    obs.resolution_method, obs.resolved_at, obs.ignored_until = "analyst", _now(), None
    obs.resolution_evidence = {**(obs.resolution_evidence or {}), "approved_by": actor, "approved_at": _now().isoformat()}
    if learn_alias and obs.name_norm:
        alias = session.scalar(select(SoftwareAlias).where(SoftwareAlias.name_norm == obs.name_norm,
                                                           SoftwareAlias.publisher_norm == obs.publisher_norm))
        if alias is None:
            session.add(SoftwareAlias(product_id=p.id, name_norm=obs.name_norm, publisher_norm=obs.publisher_norm,
                                      source="analyst", created_by=actor))
        else:
            alias.product_id = p.id
    session.add(MappingDecision(observation_id=obs.id, action=action, product_id=p.id, version=v, confidence=1.0,
                                previous=before, actor=actor, notes=notes))
    audit.record(session, actor=actor, action=f"mapping.{action}", entity_type="software_observation", entity_id=obs.id,
                 before=before, after=_snap(obs) | {"product": f"{p.cpe_part}:{p.cpe_vendor}:{p.cpe_product}",
                                                    "version": v}, reason=notes)
    session.flush()
    return old, sv.id


def reject(session: Session, obs_id: int, *, actor: str, notes: str | None = None) -> int | None:
    obs = _get(session, obs_id)
    before = _snap(obs)
    old = obs.software_version_id
    obs.software_version_id, obs.resolution_status, obs.resolution_method = None, "rejected", "analyst"
    obs.resolved_at = _now()
    session.add(MappingDecision(observation_id=obs.id, action="reject", previous=before, actor=actor, notes=notes))
    audit.record(session, actor=actor, action="mapping.reject", entity_type="software_observation", entity_id=obs.id,
                 before=before, after=_snap(obs), reason=notes)
    return old


def ignore(session: Session, obs_id: int, *, actor: str, until: datetime | None, notes: str | None = None) -> int | None:
    obs = _get(session, obs_id)
    before = _snap(obs)
    old = obs.software_version_id
    obs.software_version_id, obs.resolution_status, obs.ignored_until = None, "ignored", until
    session.add(MappingDecision(observation_id=obs.id, action="ignore", previous=before, actor=actor,
                                notes=f"until {until.date() if until else 'further notice'}; {notes or ''}".strip("; ")))
    audit.record(session, actor=actor, action="mapping.ignore", entity_type="software_observation", entity_id=obs.id,
                 before=before, after=_snap(obs) | {"until": until}, reason=notes)
    return old


def reopen(session: Session, obs_id: int, *, actor: str, notes: str | None = None) -> set[int]:
    obs = _get(session, obs_id)
    before = _snap(obs)
    obs.resolution_status, obs.ignored_until = "pending", None
    session.add(MappingDecision(observation_id=obs.id, action="reopen", previous=before, actor=actor, notes=notes))
    audit.record(session, actor=actor, action="mapping.reopen", entity_type="software_observation", entity_id=obs.id,
                 before=before, reason=notes)
    touched = resolve_observations(session, [obs], force=True)
    return touched | ({before["software_version_id"]} if before["software_version_id"] else set())


def add_note(session: Session, obs_id: int, *, actor: str, notes: str) -> None:
    obs = _get(session, obs_id)
    if not notes or not notes.strip():
        raise ReviewError("note text is empty")
    session.add(MappingDecision(observation_id=obs.id, action="note", actor=actor, notes=notes.strip()[:4000]))


def _get(session: Session, obs_id: int) -> SoftwareObservation:
    obs = session.get(SoftwareObservation, obs_id)
    if obs is None:
        raise ReviewError("observation not found")
    return obs


RULE_FIELDS = ("name", "description", "name_pattern", "publisher_pattern", "platform", "version_pattern",
               "version_source", "version_template", "update_template", "priority", "confidence", "notes")


def validate_rule(data: dict) -> None:
    for key in ("name_pattern", "publisher_pattern", "version_pattern"):
        if data.get(key):
            try:
                re.compile(data[key])
            except re.error as exc:
                raise ReviewError(f"{key}: invalid regular expression ({exc})") from exc
    if not data.get("name_pattern"):
        raise ReviewError("name_pattern is required")
    if data.get("version_source", "version") not in ("version", "name"):
        raise ReviewError("version_source must be 'version' or 'name'")
    conf = float(data.get("confidence", 0.98))
    if not 0.5 <= conf <= 1.0:
        raise ReviewError("confidence must be between 0.5 and 1.0")


def save_rule(session: Session, data: dict, *, actor: str, rule_id: int | None = None) -> tuple[SoftwareMappingRule, set[int]]:
    """Create or edit an analyst rule and apply it to every undecided observation."""
    validate_rule(data)
    p = product_for(session, product_id=data.get("product_id"), cpe=data.get("cpe"), vendor=data.get("vendor"),
                    product=data.get("product"), actor=actor)
    values = {k: data.get(k) for k in RULE_FIELDS if k in data}
    values.setdefault("name", f"{p.vendor} {p.product}")
    values["priority"] = int(values.get("priority") or 100)
    values["confidence"] = float(values.get("confidence") or 0.98)
    values["version_source"] = values.get("version_source") or "version"
    if rule_id:
        rule = session.get(SoftwareMappingRule, rule_id)
        if rule is None:
            raise ReviewError("rule not found")
        before = {k: getattr(rule, k) for k in RULE_FIELDS} | {"product_id": rule.product_id, "status": rule.status}
        for k, v in values.items():
            setattr(rule, k, v)
        rule.product_id = p.id
        if "status" in data:
            rule.status = data["status"] if data["status"] in ("active", "disabled") else rule.status
        action = "mapping_rule.updated"
    else:
        before = None
        rule = SoftwareMappingRule(product_id=p.id, status="active", source="analyst", created_by=actor,
                                   approved_by=actor, approved_at=_now(), **values)
        session.add(rule)
        action = "mapping_rule.created"
    session.flush()
    audit.record(session, actor=actor, action=action, entity_type="software_mapping_rule", entity_id=rule.id,
                 before=before, after={k: getattr(rule, k) for k in RULE_FIELDS} | {"product_id": p.id,
                                                                                   "status": rule.status})
    undecided = session.scalars(select(SoftwareObservation).where(
        SoftwareObservation.resolution_status.in_(("pending", "auto", "needs_review", "unmapped")))).all()
    touched = resolve_observations(session, list(undecided))
    return rule, touched


def candidates(session: Session, obs: SoftwareObservation) -> list[dict]:
    return Resolver(session).suggestions(obs, limit=8)


def similar_approved(session: Session, obs: SoftwareObservation, limit: int = 8) -> list[dict]:
    first = (obs.name_norm.split() or [""])[0]
    q = (select(SoftwareObservation, SoftwareVersion, SoftwareProduct)
         .join(SoftwareVersion, SoftwareVersion.id == SoftwareObservation.software_version_id)
         .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id)
         .where(SoftwareObservation.id != obs.id,
                SoftwareObservation.resolution_status.in_(("approved", "auto")),
                or_(SoftwareObservation.name_norm == obs.name_norm,
                    SoftwareObservation.name_norm.like(f"{first} %") if first else False,
                    SoftwareObservation.publisher_norm == obs.publisher_norm if obs.publisher_norm else False))
         .order_by(SoftwareObservation.resolution_status, SoftwareObservation.asset_count.desc()).limit(limit))
    return [{"observation_id": o.id, "name": o.raw_name, "version": o.raw_version, "publisher": o.publisher,
             "mapped_to": f"{p.vendor} {p.product} {v.version}", "cpe": f"{p.cpe_part}:{p.cpe_vendor}:{p.cpe_product}",
             "status": o.resolution_status, "confidence": o.resolution_confidence, "assets": o.asset_count}
            for o, v, p in session.execute(q).all()]


def preview_matches(session: Session, *, part: str, vendor: str, product: str, version: str, update: str = "",
                    platforms: frozenset[str] = frozenset()) -> dict:
    """What approving would mean: applicable CVEs for this identity (no writes)."""
    from app.matching.applicability import evaluate
    from app.matching.engine import _criteria
    probe = SoftwareProduct(vendor=vendor, product=product, cpe_part=part, cpe_vendor=vendor, cpe_product=product)
    crit = _criteria(session, probe, None)
    hits = {"confirmed": 0, "conditional": 0, "review": 0}
    cves = []
    from app.models import Vulnerability
    for vid, cs in crit.items():
        o = evaluate(version, update, "generic", cs, platforms)
        if o:
            hits[o.level] += 1
            cves.append(vid)
    names = dict(session.execute(select(Vulnerability.id, Vulnerability.cve_id).where(
        Vulnerability.id.in_(cves[:200]))).all()) if cves else {}
    return {"criteria_vulnerabilities": len(crit), "applicable": hits, "sample": sorted(names.values())[:10]}
