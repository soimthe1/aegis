"""
Organisational risk score (0-100). CVSS is one input, not the answer.

    score = 100 * sum(w_i * x_i) / sum(w_i)        over the inputs that are KNOWN

| input          | x_i                                                                          |
|----------------|------------------------------------------------------------------------------|
| cvss           | base score / 10 (unknown when the CVE has no score)                          |
| kev            | 1 if listed in CISA KEV, else 0                                              |
| epss           | EPSS probability (unknown when the CVE has no EPSS score)                   |
| asset_context  | mean of: breadth = log(1+assets)/log(1+breadth_reference); 1 if any server;  |
|                | catalogue business criticality (critical 1 .. low .25) when the CSV gives it |
| fix_available  | 1 if the source states a first unaffected version (weight 0 by default)      |
| age            | min(days since published / 365, 1) (weight 0 by default)                     |

Then: KEV exposures are raised to at least `kev_floor`; conditional applicability (platform not
verified) is multiplied by `conditional_factor`. Bands from thresholds. Unknown inputs are dropped
from the denominator and named in the explanation - nothing is invented.
"""
from __future__ import annotations

import logging
import math
from datetime import datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.orm import Session

from app.db import session_scope
from app.models import Exposure, RiskModel, RiskScoreHistory, Vulnerability

log = logging.getLogger("app.risk")

DEFAULT_WEIGHTS = {"cvss": 40, "kev": 30, "epss": 20, "asset_context": 10, "fix_available": 0, "age": 0}
DEFAULT_THRESHOLDS = {"critical": 75, "high": 50, "medium": 25, "kev_floor": 75, "conditional_factor": 0.9,
                      "breadth_reference": 1000}
CRITICALITY = {"critical": 1.0, "high": 0.75, "medium": 0.5, "low": 0.25}
INPUT_LABELS = {"cvss": "CVSS base score", "kev": "CISA KEV status", "epss": "EPSS probability",
                "asset_context": "Asset context", "fix_available": "Source-stated fixed version", "age": "Age"}


def validate_model(weights: dict, thresholds: dict) -> None:
    unknown = set(weights) - set(DEFAULT_WEIGHTS)
    if unknown:
        raise ValueError(f"unknown risk inputs: {sorted(unknown)}")
    if any(not isinstance(v, (int, float)) or v < 0 or v > 100 for v in weights.values()):
        raise ValueError("weights must be numbers between 0 and 100")
    if sum(weights.values()) <= 0:
        raise ValueError("at least one weight must be positive")
    t = {**DEFAULT_THRESHOLDS, **thresholds}
    if not (100 >= t["critical"] > t["high"] > t["medium"] >= 0):
        raise ValueError("thresholds must satisfy 100 >= critical > high > medium >= 0")
    if not 0 < t["conditional_factor"] <= 1:
        raise ValueError("conditional_factor must be in (0, 1]")
    if not 0 <= t["kev_floor"] <= 100:
        raise ValueError("kev_floor must be between 0 and 100")


def band(score: float, thresholds: dict) -> str:
    if score >= thresholds["critical"]:
        return "critical"
    if score >= thresholds["high"]:
        return "high"
    if score >= thresholds["medium"]:
        return "medium"
    return "low"


def compute(inputs: dict, weights: dict, thresholds: dict) -> tuple[float, str, list[dict]]:
    """Pure function: inputs -> (score, band, explanation)."""
    t = {**DEFAULT_THRESHOLDS, **thresholds}
    w = {**{k: 0 for k in DEFAULT_WEIGHTS}, **weights}
    values: dict[str, float | None] = {}
    notes: dict[str, str] = {}

    cvss = inputs.get("cvss")
    values["cvss"] = None if cvss is None else max(0.0, min(float(cvss) / 10, 1.0))
    if cvss is None:
        notes["cvss"] = "no CVSS score published for this CVE"
    values["kev"] = 1.0 if inputs.get("kev") else 0.0
    epss = inputs.get("epss")
    values["epss"] = None if epss is None else max(0.0, min(float(epss), 1.0))
    if epss is None:
        notes["epss"] = "no EPSS score imported for this CVE"

    parts, part_notes = [], []
    n = int(inputs.get("asset_count") or 0)
    ref = max(int(t["breadth_reference"]), 1)
    breadth = min(math.log10(1 + n) / math.log10(1 + ref), 1.0)
    parts.append(breadth)
    part_notes.append(f"{n} affected asset(s) (breadth {breadth:.2f})")
    servers = int(inputs.get("server_count") or 0)
    parts.append(1.0 if servers else 0.0)
    part_notes.append(f"{servers} server(s)")
    crit = inputs.get("max_criticality")
    if crit in CRITICALITY:
        parts.append(CRITICALITY[crit])
        part_notes.append(f"highest business criticality {crit}")
    else:
        part_notes.append("business criticality not in the catalogue (not scored)")
    values["asset_context"] = sum(parts) / len(parts)
    notes["asset_context"] = "; ".join(part_notes)
    values["fix_available"] = 1.0 if inputs.get("fix_known") else 0.0
    age = inputs.get("age_days")
    values["age"] = None if age is None else min(max(age, 0) / 365, 1.0)

    used = {k: v for k, v in values.items() if v is not None and w.get(k, 0) > 0}
    denominator = sum(w[k] for k in used)
    raw = 100 * sum(w[k] * v for k, v in used.items()) / denominator if denominator else 0.0
    explanation = []
    for key in DEFAULT_WEIGHTS:
        weight = w.get(key, 0)
        value = values.get(key)
        explanation.append({
            "input": key, "label": INPUT_LABELS[key], "weight": weight,
            "value": None if value is None else round(value, 4),
            "contribution": round(100 * weight * value / denominator, 2) if (value is not None and weight and denominator) else 0,
            "status": "disabled" if not weight else ("unknown" if value is None else "used"),
            "note": notes.get(key, ""),
        })
    score = raw
    if inputs.get("kev") and score < t["kev_floor"]:
        explanation.append({"input": "kev_floor", "label": "KEV floor", "note":
                            f"known exploited: raised from {score:.1f} to the KEV floor {t['kev_floor']}"})
        score = float(t["kev_floor"])
    if inputs.get("match_status") == "conditional":
        explanation.append({"input": "conditional", "label": "Conditional applicability", "note":
                            f"platform condition not verified: x{t['conditional_factor']}"})
        score *= t["conditional_factor"]
    score = round(min(max(score, 0.0), 100.0), 1)
    return score, band(score, t), explanation


# ---------------------------------------------------------------------------------------------
def active_model(session: Session) -> RiskModel:
    model = session.scalar(select(RiskModel).where(RiskModel.active))
    if model is None:
        model = RiskModel(version=1, name="Default organisational risk model", weights=dict(DEFAULT_WEIGHTS),
                          thresholds=dict(DEFAULT_THRESHOLDS), active=True, created_by="system",
                          notes="Initial model created automatically.")
        session.add(model)
        session.flush()
    return model


def exposure_inputs(x: Exposure, v: Vulnerability) -> dict:
    age = None
    if v.published:
        age = (datetime.now(timezone.utc) - v.published).days
    return {"cvss": float(v.cvss_score) if v.cvss_score is not None else None, "kev": v.kev, "epss": v.epss,
            "epss_percentile": v.epss_percentile, "asset_count": x.asset_count, "server_count": x.server_count,
            "workstation_count": x.workstation_count, "max_criticality": x.max_asset_criticality,
            "fix_known": bool(x.first_unaffected_version), "age_days": age, "match_status": x.match_status}


def score_exposures(session: Session, exposure_ids: list[int] | None = None, *, force_history: bool = False) -> int:
    """(Re)score exposures; history row only when score, band or model changes."""
    model = active_model(session)
    q = select(Exposure, Vulnerability).join(Vulnerability, Vulnerability.id == Exposure.vulnerability_id)
    if exposure_ids is not None:
        if not exposure_ids:
            return 0
        q = q.where(Exposure.id.in_(exposure_ids))
    changed = 0
    for x, v in session.execute(q.execution_options(yield_per=1000)):
        inputs = exposure_inputs(x, v)
        score, b, explanation = compute(inputs, model.weights, model.thresholds)
        if (force_history or x.risk_score is None or abs((x.risk_score or 0) - score) >= 0.05 or x.risk_band != b
                or x.risk_model_version != model.version):
            x.risk_score, x.risk_band, x.risk_model_version = score, b, model.version
            session.add(RiskScoreHistory(exposure_id=x.id, model_version=model.version, score=score, band=b,
                                         inputs=inputs, explanation=explanation))
            changed += 1
    return changed


def explain(session: Session, exposure: Exposure) -> dict:
    model = active_model(session)
    v = session.get(Vulnerability, exposure.vulnerability_id)
    inputs = exposure_inputs(exposure, v)
    score, b, explanation = compute(inputs, model.weights, model.thresholds)
    return {"score": score, "band": b, "model_version": model.version, "model_name": model.name,
            "inputs": inputs, "explanation": explanation}


def recalculate_for_import(import_id: int) -> dict:
    with session_scope() as s:
        ids = s.scalars(text("""
            SELECT DISTINCT x.id FROM exposure x JOIN vulnerability_change c ON c.vulnerability_id = x.vulnerability_id
            WHERE c.import_id = :imp"""), {"imp": import_id}).all()
        scored = score_exposures(s, list(ids))
    return {"exposures": len(ids), "scored": scored}


def recalculate_all() -> dict:
    with session_scope() as s:
        scored = score_exposures(s, None)
    return {"scored": scored}

