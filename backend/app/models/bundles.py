"""Bundle intake, verification and import bookkeeping."""
from __future__ import annotations

from datetime import datetime
from typing import Any

from sqlalchemy import ARRAY, BigInteger, Boolean, Float, ForeignKey, Index, Integer, String, Text, UniqueConstraint
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, utcnow


class Bundle(Base):
    """A verified logical bundle (all segments share it). Facts come from the signed manifest."""
    __tablename__ = "bundle"

    id: Mapped[str] = mapped_column(String(36), primary_key=True)           # manifest bundle_id
    producer_id: Mapped[str] = mapped_column(String(64))
    producer_version: Mapped[str | None] = mapped_column(String(64))
    sequence: Mapped[int] = mapped_column(BigInteger)
    previous_sequence: Mapped[int | None] = mapped_column(BigInteger)
    bundle_type: Mapped[str] = mapped_column(String(16))                    # baseline | delta
    is_recovery: Mapped[bool] = mapped_column(Boolean, default=False)
    recovery_reason: Mapped[str | None] = mapped_column(Text)
    covers_sequences: Mapped[list[int]] = mapped_column(ARRAY(BigInteger), default=list)
    baseline_id: Mapped[str] = mapped_column(String(36))
    contract_version: Mapped[str] = mapped_column(String(16))
    source_created_at: Mapped[datetime]
    segment_count: Mapped[int] = mapped_column(Integer, default=1)
    segments_merged: Mapped[list[int]] = mapped_column(ARRAY(Integer), default=list)
    signing_key_id: Mapped[str] = mapped_column(String(64))
    providers: Mapped[dict[str, Any]] = mapped_column(default=dict)         # manifest providers section
    status: Mapped[str] = mapped_column(String(16), default="importing")    # importing|partial|imported|rolled_back
    imported_at: Mapped[datetime | None]
    rolled_back_at: Mapped[datetime | None]
    rolled_back_by: Mapped[str | None] = mapped_column(String(128))

    __table_args__ = (UniqueConstraint("producer_id", "sequence", name="uq_bundle_producer_sequence"),)


class BundleImport(IdMixin, Base):
    """One attempt to import one archive (one segment)."""
    __tablename__ = "bundle_import"

    bundle_id: Mapped[str | None] = mapped_column(ForeignKey("bundle.id"))
    segment_index: Mapped[int | None] = mapped_column(Integer)
    file_name: Mapped[str] = mapped_column(String(255))
    archive_path: Mapped[str | None] = mapped_column(Text)
    archive_sha256: Mapped[str | None] = mapped_column(String(64), index=True)
    archive_size: Mapped[int | None] = mapped_column(BigInteger)
    source: Mapped[str] = mapped_column(String(16))                         # upload | intake | cli
    operator: Mapped[str] = mapped_column(String(128))
    status: Mapped[str] = mapped_column(String(16), default="queued")
    # queued | running | completed | failed | rejected | duplicate | rolled_back
    stage: Mapped[str] = mapped_column(String(24), default="received")
    progress: Mapped[float] = mapped_column(Float, default=0.0)
    manifest: Mapped[dict[str, Any] | None]
    signature: Mapped[dict[str, Any] | None]                                # key_id, status, detail
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict)
    warnings: Mapped[list[Any]] = mapped_column(default=list)
    gap_report: Mapped[dict[str, Any] | None]
    error_code: Mapped[str | None] = mapped_column(String(64))
    error_message: Mapped[str | None] = mapped_column(Text)
    job_id: Mapped[int | None] = mapped_column(BigInteger)
    notes: Mapped[str | None] = mapped_column(Text)
    queued_at: Mapped[datetime] = mapped_column(default=utcnow)
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]

    __table_args__ = (Index("ix_bundle_import_status", "status"),)


class BundleImportStage(IdMixin, Base):
    __tablename__ = "bundle_import_stage"

    import_id: Mapped[int] = mapped_column(ForeignKey("bundle_import.id", ondelete="CASCADE"))
    stage: Mapped[str] = mapped_column(String(24))
    status: Mapped[str] = mapped_column(String(16), default="pending")      # pending|running|done|failed|skipped
    started_at: Mapped[datetime | None]
    finished_at: Mapped[datetime | None]
    records: Mapped[int | None] = mapped_column(BigInteger)
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)

    __table_args__ = (UniqueConstraint("import_id", "stage", name="uq_bundle_import_stage"),)


class BundleImportError(IdMixin, Base):
    __tablename__ = "bundle_import_error"

    import_id: Mapped[int] = mapped_column(ForeignKey("bundle_import.id", ondelete="CASCADE"), index=True)
    stage: Mapped[str] = mapped_column(String(24))
    code: Mapped[str] = mapped_column(String(64))
    message: Mapped[str] = mapped_column(Text)
    file: Mapped[str | None] = mapped_column(Text)
    line: Mapped[int | None] = mapped_column(BigInteger)
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
    at: Mapped[datetime] = mapped_column(default=utcnow)


class BundleFile(IdMixin, Base):
    """A data file of an import, with its staging checkpoint."""
    __tablename__ = "bundle_file"

    import_id: Mapped[int] = mapped_column(ForeignKey("bundle_import.id", ondelete="CASCADE"), index=True)
    path: Mapped[str] = mapped_column(Text)
    provider: Mapped[str] = mapped_column(String(32))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    records: Mapped[int] = mapped_column(BigInteger)
    status: Mapped[str] = mapped_column(String(16), default="pending")      # pending | staged
    staged_records: Mapped[int] = mapped_column(BigInteger, default=0)
    staged_at: Mapped[datetime | None]


class StagedRecord(IdMixin, Base):
    """Raw provider records of an import, between verification and merge."""
    __tablename__ = "stg_record"

    import_id: Mapped[int] = mapped_column(BigInteger)
    provider: Mapped[str] = mapped_column(String(32))
    file_id: Mapped[int] = mapped_column(BigInteger)
    line_no: Mapped[int] = mapped_column(BigInteger)
    record_key: Mapped[str] = mapped_column(String(64))
    source_modified: Mapped[datetime | None]
    raw: Mapped[dict[str, Any]]

    __table_args__ = (Index("ix_stg_record_import", "import_id", "provider", "id"),)


class StagedEpss(Base):
    __tablename__ = "stg_epss"

    import_id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    epss: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)
