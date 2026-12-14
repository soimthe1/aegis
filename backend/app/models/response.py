"""Operational response: remediation campaigns/tasks and risk exceptions."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import BigInteger, Date, Float, ForeignKey, Index, String, Text
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, TimestampMixin, utcnow


class RemediationCampaign(IdMixin, TimestampMixin, Base):
    __tablename__ = "remediation_campaign"

    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    owner: Mapped[str | None] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16), default="active")     # planned|active|completed|cancelled
    priority: Mapped[str] = mapped_column(String(16), default="high")     # critical|high|medium|low
    due_date: Mapped[date | None] = mapped_column(Date)
    created_by: Mapped[str] = mapped_column(String(128))
    closed_at: Mapped[datetime | None]


class RemediationTask(IdMixin, TimestampMixin, Base):
    __tablename__ = "remediation_task"

    campaign_id: Mapped[int | None] = mapped_column(ForeignKey("remediation_campaign.id", ondelete="SET NULL"),
                                                    index=True)
    exposure_id: Mapped[int | None] = mapped_column(ForeignKey("exposure.id", ondelete="SET NULL"), index=True)
    title: Mapped[str] = mapped_column(String(255))
    recommended_fix: Mapped[str | None] = mapped_column(Text)
    asset_scope: Mapped[list[Any] | None]                                  # None = all affected assets
    owner: Mapped[str | None] = mapped_column(String(128))
    priority: Mapped[str] = mapped_column(String(16), default="high")
    status: Mapped[str] = mapped_column(String(16), default="not_started")
    # not_started | planned | in_progress | blocked | completed | cancelled
    due_date: Mapped[date | None] = mapped_column(Date)
    manual_progress: Mapped[float | None] = mapped_column(Float)          # None = derived from exposure state
    baseline_asset_count: Mapped[int | None] = mapped_column(BigInteger)   # affected assets when created
    created_by: Mapped[str] = mapped_column(String(128))
    completed_at: Mapped[datetime | None]

    __table_args__ = (Index("ix_remediation_task_status", "status"),)


class RemediationNote(IdMixin, Base):
    __tablename__ = "remediation_note"

    task_id: Mapped[int | None] = mapped_column(ForeignKey("remediation_task.id", ondelete="CASCADE"), index=True)
    campaign_id: Mapped[int | None] = mapped_column(ForeignKey("remediation_campaign.id", ondelete="CASCADE"))
    author: Mapped[str] = mapped_column(String(128))
    body: Mapped[str] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class RiskException(IdMixin, TimestampMixin, Base):
    """Accepted risk for an exposure (optionally a subset of its assets). Always expires."""
    __tablename__ = "risk_exception"

    exposure_id: Mapped[int] = mapped_column(ForeignKey("exposure.id", ondelete="CASCADE"), index=True)
    asset_scope: Mapped[list[Any] | None]                                  # None = all affected assets
    justification: Mapped[str] = mapped_column(Text)
    compensating_controls: Mapped[str | None] = mapped_column(Text)
    requested_by: Mapped[str] = mapped_column(String(128))
    approver: Mapped[str | None] = mapped_column(String(128))              # requested approver
    status: Mapped[str] = mapped_column(String(16), default="requested")
    # requested | approved | rejected | expired | revoked
    expires_at: Mapped[date] = mapped_column(Date)
    decided_by: Mapped[str | None] = mapped_column(String(128))
    decided_at: Mapped[datetime | None]
    decision_note: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (Index("ix_risk_exception_status", "status", "expires_at"),)


class ExceptionDecision(IdMixin, Base):
    __tablename__ = "exception_decision"

    exception_id: Mapped[int] = mapped_column(ForeignKey("risk_exception.id", ondelete="CASCADE"), index=True)
    action: Mapped[str] = mapped_column(String(16))     # submitted|approved|rejected|revoked|expired|commented
    actor: Mapped[str] = mapped_column(String(128))
    note: Mapped[str | None] = mapped_column(Text)
    at: Mapped[datetime] = mapped_column(default=utcnow)
