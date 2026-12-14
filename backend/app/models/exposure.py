"""Exposure (vulnerability x software present here), its history, risk and applicability reviews."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import BigInteger, Boolean, Date, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, utcnow


class Exposure(IdMixin, Base):
    __tablename__ = "exposure"

    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"))
    software_version_id: Mapped[int] = mapped_column(ForeignKey("software_version.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16), default="open")              # open | resolved
    match_status: Mapped[str] = mapped_column(String(20))      # confirmed | conditional | analyst_confirmed
    confidence: Mapped[float] = mapped_column(Float)
    evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    vulnerability_revision_id: Mapped[int | None] = mapped_column(BigInteger)
    first_unaffected_version: Mapped[str | None] = mapped_column(String(128))   # only from versionEndExcluding
    asset_count: Mapped[int] = mapped_column(Integer, default=0)
    server_count: Mapped[int] = mapped_column(Integer, default=0)
    workstation_count: Mapped[int] = mapped_column(Integer, default=0)
    max_asset_criticality: Mapped[str | None] = mapped_column(String(16))
    first_detected_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_evaluated_at: Mapped[datetime] = mapped_column(default=utcnow)
    resolved_at: Mapped[datetime | None]
    resolution_reason: Mapped[str | None] = mapped_column(String(64))
    reopened_count: Mapped[int] = mapped_column(Integer, default=0)
    risk_score: Mapped[float | None] = mapped_column(Float)
    risk_band: Mapped[str | None] = mapped_column(String(16))
    risk_model_version: Mapped[int | None] = mapped_column(Integer)
    exception_state: Mapped[str] = mapped_column(String(16), default="none")    # none | requested | active | expired
    remediation_state: Mapped[str] = mapped_column(String(16), default="none")  # none | planned | in_progress | completed

    __table_args__ = (
        UniqueConstraint("vulnerability_id", "software_version_id", name="uq_exposure_pair"),
        Index("ix_exposure_status_risk", "status", "risk_score"),
        Index("ix_exposure_version", "software_version_id"),
        Index("ix_exposure_open_band", "status", "risk_band", "software_version_id"),
        # storage parameter toast_tuple_target=128 is set by migration 0002 (keeps evidence out of the heap)
    )


class ExposureEvent(IdMixin, Base):
    __tablename__ = "exposure_event"

    exposure_id: Mapped[int] = mapped_column(ForeignKey("exposure.id", ondelete="CASCADE"), index=True)
    event: Mapped[str] = mapped_column(String(32))
    # detected | resolved | reopened | applicability_changed | risk_changed | exception_* | remediation_*
    cause_type: Mapped[str] = mapped_column(String(16))    # bundle | swip | reconciliation | analyst | risk | system
    cause_ref: Mapped[str | None] = mapped_column(String(64))
    details: Mapped[dict[str, Any]] = mapped_column(default=dict)
    at: Mapped[datetime] = mapped_column(default=utcnow)


class ApplicabilityReview(IdMixin, Base):
    """Cases the deterministic engine refuses to decide alone (never silently dropped)."""
    __tablename__ = "applicability_review"

    kind: Mapped[str] = mapped_column(String(32))      # unsupported_configuration | not_analyzed
    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"))
    software_version_id: Mapped[int] = mapped_column(ForeignKey("software_version.id", ondelete="CASCADE"))
    status: Mapped[str] = mapped_column(String(16), default="open")   # open | confirmed | dismissed | obsolete
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (UniqueConstraint("kind", "vulnerability_id", "software_version_id",
                                       name="uq_applicability_review"),
                      Index("ix_applicability_review_status", "status"))


class RiskModel(IdMixin, Base):
    __tablename__ = "risk_model"

    version: Mapped[int] = mapped_column(Integer, unique=True)
    name: Mapped[str] = mapped_column(String(128))
    weights: Mapped[dict[str, Any]]
    thresholds: Mapped[dict[str, Any]]
    active: Mapped[bool] = mapped_column(Boolean, default=False)
    notes: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(128), default="system")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class RiskScoreHistory(IdMixin, Base):
    __tablename__ = "risk_score_history"

    exposure_id: Mapped[int] = mapped_column(ForeignKey("exposure.id", ondelete="CASCADE"), index=True)
    model_version: Mapped[int] = mapped_column(Integer)
    score: Mapped[float] = mapped_column(Float)
    band: Mapped[str] = mapped_column(String(16))
    inputs: Mapped[dict[str, Any]]
    explanation: Mapped[list[Any]]
    computed_at: Mapped[datetime] = mapped_column(default=utcnow)


class MetricSnapshot(Base):
    """Daily trend points (exposures by band, KEV, EPSS, remediation...)."""
    __tablename__ = "metric_snapshot"

    day: Mapped[date] = mapped_column(Date, primary_key=True)
    metric: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[float] = mapped_column(Float)


class ReconciliationRun(IdMixin, Base):
    __tablename__ = "reconciliation_run"

    trigger: Mapped[str] = mapped_column(String(16))             # schedule | manual | mapping_change
    status: Mapped[str] = mapped_column(String(16), default="running")
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
    versions_checked: Mapped[int] = mapped_column(Integer, default=0)
    pairs_evaluated: Mapped[int] = mapped_column(BigInteger, default=0)
    created: Mapped[int] = mapped_column(Integer, default=0)
    resolved: Mapped[int] = mapped_column(Integer, default=0)
    changed: Mapped[int] = mapped_column(Integer, default=0)
    reviews_opened: Mapped[int] = mapped_column(Integer, default=0)
    drift: Mapped[list[Any]] = mapped_column(default=list)       # sample of corrected differences
    error: Mapped[str | None] = mapped_column(Text)
