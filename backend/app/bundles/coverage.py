"""
Intelligence completeness (contract section 5.2).

For each incremental provider the union of covered (from_ts, to_ts] intervals must reach back to
a baseline without holes. Any hole means some source changes may be missing: production keeps
working with what it has but reports a DEGRADED intelligence state, naming the hole and the
missing sequence numbers, until a missing bundle or a recovery delta covers it.
"""
from __future__ import annotations

from datetime import datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.bundles.manifest import SUPPORTED_PROVIDERS
from app.models import Bundle, CoverageInterval


def provider_coverage(session: Session, provider: str) -> dict:
    intervals = session.scalars(
        select(CoverageInterval).where(CoverageInterval.provider == provider, CoverageInterval.active)
        .order_by(CoverageInterval.from_ts.asc().nulls_first(), CoverageInterval.to_ts)).all()
    if not intervals:
        return {"provider": provider, "state": "no_data", "baseline": False, "high_water": None, "gaps": [],
                "degraded": True}
    baseline = intervals[0].from_ts is None
    gaps: list[dict] = []
    covered_to: datetime | None = None
    covered_seq: int | None = None
    for iv in intervals:
        if covered_to is None:
            if iv.from_ts is not None:          # no baseline: everything before the first delta is unknown
                gaps.append({"from": None, "to": iv.from_ts.isoformat(), "after_sequence": None,
                             "before_sequence": iv.sequence})
            covered_to, covered_seq = iv.to_ts, iv.sequence
            continue
        if iv.from_ts is not None and iv.from_ts > covered_to:
            gaps.append({"from": covered_to.isoformat(), "to": iv.from_ts.isoformat(),
                         "after_sequence": covered_seq, "before_sequence": iv.sequence})
        if iv.to_ts > covered_to:
            covered_to, covered_seq = iv.to_ts, iv.sequence
    return {"provider": provider, "state": "degraded" if gaps else "complete", "baseline": baseline,
            "high_water": covered_to.isoformat(), "gaps": gaps, "degraded": bool(gaps)}


def missing_sequences(session: Session) -> list[dict]:
    """Per producer: sequences after the latest imported baseline that were never imported."""
    out = []
    producers = session.scalars(select(Bundle.producer_id).distinct()).all()
    for producer in producers:
        rows = session.execute(select(Bundle.sequence, Bundle.bundle_type, Bundle.covers_sequences)
                               .where(Bundle.producer_id == producer, Bundle.status == "imported")).all()
        if not rows:
            continue
        baselines = [seq for seq, kind, _ in rows if kind == "baseline"]
        start = max(baselines) if baselines else min(seq for seq, _, _ in rows)
        have = {seq for seq, _, _ in rows}
        recovered = {s for _, _, covers in rows for s in (covers or [])}
        top = max(have)
        missing = [s for s in range(start + 1, top) if s not in have]
        if missing:
            out.append({"producer_id": producer, "missing": missing[:200], "missing_count": len(missing),
                        "recovered_by_recovery_bundle": sorted(set(missing) & recovered)[:200]})
    return out


def intelligence_completeness(session: Session) -> dict:
    providers = [provider_coverage(session, p) for p, kind in SUPPORTED_PROVIDERS.items() if kind == "incremental"]
    seqs = missing_sequences(session)
    degraded = any(p["degraded"] for p in providers)
    return {"state": "degraded" if degraded else "complete", "providers": providers, "missing_sequences": seqs,
            "unresolved_missing_sequences": sum(
                len(set(s["missing"]) - set(s["recovered_by_recovery_bundle"])) for s in seqs)}
