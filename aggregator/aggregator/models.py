"""Database tables (SQLAlchemy 2). Schema changes go through Alembic migrations in migrations/."""
from __future__ import annotations

import uuid
from datetime import datetime

from sqlalchemy import (BigInteger, Boolean, DateTime, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint, func, text)
from sqlalchemy.dialects.postgresql import JSON, JSONB, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column


class Base(DeclarativeBase):
    pass


TS = DateTime(timezone=True)


class ProviderState(Base):
    """Synchronization state per provider (one row each)."""

    __tablename__ = "provider_state"
    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    last_attempt_at: Mapped[datetime | None] = mapped_column(TS)
    last_success_at: Mapped[datetime | None] = mapped_column(TS)
    # Incremental providers: everything with source lastModified <= cursor is stored.
    cursor: Mapped[datetime | None] = mapped_column(TS)
    # True once a complete-corpus fetch finished (a baseline bundle requires it).
    baseline_complete: Mapped[bool] = mapped_column(Boolean, default=False, server_default=text("false"))
    # Where the stored data came from: live | fixture. A sync from the other source is refused, because mixing
    # them moves cursors and makes bundles claim coverage they do not contain.
    source: Mapped[str | None] = mapped_column(String(16))
    dataset_version: Mapped[str | None] = mapped_column(String(64))
    last_run_new: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_run_modified: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    last_run_retries: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    total_failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    validation_status: Mapped[str] = mapped_column(String(16), default="unknown", server_default="unknown")
    last_error: Mapped[str | None] = mapped_column(Text)
    last_reconcile_at: Mapped[datetime | None] = mapped_column(TS)
    last_reconcile_drift: Mapped[int | None] = mapped_column(Integer)


class SyncRun(Base):
    __tablename__ = "sync_runs"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    provider: Mapped[str] = mapped_column(String(32), index=True)
    mode: Mapped[str] = mapped_column(String(16))  # baseline | incremental | snapshot | reconcile
    status: Mapped[str] = mapped_column(String(16), default="running")  # running | succeeded | failed
    started_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    finished_at: Mapped[datetime | None] = mapped_column(TS)
    cursor_from: Mapped[datetime | None] = mapped_column(TS)
    cursor_to: Mapped[datetime | None] = mapped_column(TS)
    dataset_version: Mapped[str | None] = mapped_column(String(64))
    fetched: Mapped[int] = mapped_column(Integer, default=0)
    new: Mapped[int] = mapped_column(Integer, default=0)
    modified: Mapped[int] = mapped_column(Integer, default=0)
    unchanged: Mapped[int] = mapped_column(Integer, default=0)
    drift: Mapped[int] = mapped_column(Integer, default=0)
    retries: Mapped[int] = mapped_column(Integer, default=0)
    error: Mapped[str | None] = mapped_column(Text)
    job_id: Mapped[int | None] = mapped_column(BigInteger)


class NvdCve(Base):
    __tablename__ = "nvd_cve"
    # "C" collation: byte order, as the contract sorts by cve.id (and the index serves the export).
    cve_id: Mapped[str] = mapped_column(String(32, collation="C"), primary_key=True)
    last_modified: Mapped[datetime] = mapped_column(TS)
    published: Mapped[datetime | None] = mapped_column(TS)
    vuln_status: Mapped[str | None] = mapped_column(String(64))
    # `json` (not jsonb) keeps the record text byte-for-byte as received, including key order,
    # so bundles ship the provider's own serialization; still queryable with -> / ->>.
    raw: Mapped[dict] = mapped_column(JSON)
    content_sha256: Mapped[str] = mapped_column(String(64))
    first_seen: Mapped[datetime] = mapped_column(TS)
    updated_at: Mapped[datetime] = mapped_column(TS)  # local content change time (display only)
    # Monotonic change counters from sequence nvd_change_seq: clock-independent "changed since the
    # last bundle" (wall clocks of DB hosts and VMs can step backwards).
    change_seq: Mapped[int] = mapped_column(BigInteger)
    first_seq: Mapped[int] = mapped_column(BigInteger)
    last_changed_run_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("sync_runs.id"))
    __table_args__ = (
        Index("ix_nvd_cve_lastmod", "last_modified", "cve_id"),
        Index("ix_nvd_cve_change_seq", "change_seq"),
    )


class Snapshot(Base):
    """One stored snapshot of a snapshot provider; the bytes live under data/snapshots/<provider>/."""

    __tablename__ = "snapshots"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    provider: Mapped[str] = mapped_column(String(32))
    dataset_version: Mapped[str] = mapped_column(String(64))
    to_state: Mapped[dict] = mapped_column(JSON)  # json keeps key order for the manifest
    file_name: Mapped[str] = mapped_column(String(255))
    sha256: Mapped[str] = mapped_column(String(64))
    size: Mapped[int] = mapped_column(BigInteger)
    records: Mapped[int] = mapped_column(Integer)
    fetched_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    file_present: Mapped[bool] = mapped_column(Boolean, default=True, server_default=text("true"))
    sync_run_id: Mapped[int | None] = mapped_column(BigInteger, ForeignKey("sync_runs.id"))
    __table_args__ = (UniqueConstraint("provider", "dataset_version"),)


class ProducerSequence(Base):
    __tablename__ = "producer_sequences"
    producer_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    last_sequence: Mapped[int] = mapped_column(Integer, default=0)


class Bundle(Base):
    __tablename__ = "bundles"
    id: Mapped[uuid.UUID] = mapped_column(UUID(as_uuid=True), primary_key=True)
    producer_id: Mapped[str] = mapped_column(String(64))
    sequence: Mapped[int | None] = mapped_column(Integer)  # assigned once the data is exported
    previous_sequence: Mapped[int | None] = mapped_column(Integer)
    bundle_type: Mapped[str] = mapped_column(String(16))  # baseline | delta
    is_recovery: Mapped[bool] = mapped_column(Boolean, default=False)
    recovery_reason: Mapped[str | None] = mapped_column(Text)
    covers_sequences: Mapped[list] = mapped_column(JSONB, default=list)
    baseline_id: Mapped[uuid.UUID | None] = mapped_column(UUID(as_uuid=True))
    baseline_sequence: Mapped[int | None] = mapped_column(Integer)
    status: Mapped[str] = mapped_column(String(16), default="building")
    # building | ready | dispatched | failed | superseded
    file_name: Mapped[str | None] = mapped_column(String(255))
    size: Mapped[int | None] = mapped_column(BigInteger)
    archive_sha256: Mapped[str | None] = mapped_column(String(64))
    key_id: Mapped[str | None] = mapped_column(String(64))
    providers: Mapped[dict | None] = mapped_column(JSON)  # manifest `providers` section (json: keeps order)
    files: Mapped[list | None] = mapped_column(JSON)  # manifest `files` section
    manifest: Mapped[str | None] = mapped_column(Text)  # exact signed bytes (UTF-8)
    data_snapshot_seq: Mapped[int | None] = mapped_column(BigInteger)  # nvd_change_seq high-water mark
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    dispatched_at: Mapped[datetime | None] = mapped_column(TS)
    transferred_at: Mapped[datetime | None] = mapped_column(TS)
    transferred_by: Mapped[str | None] = mapped_column(String(64))  # operator
    error: Mapped[str | None] = mapped_column(Text)
    job_id: Mapped[int | None] = mapped_column(BigInteger)
    __table_args__ = (UniqueConstraint("producer_id", "sequence"),)


class Job(Base):
    __tablename__ = "jobs"
    id: Mapped[int] = mapped_column(BigInteger, primary_key=True)
    kind: Mapped[str] = mapped_column(String(32))
    payload: Mapped[dict] = mapped_column(JSONB, default=dict)
    status: Mapped[str] = mapped_column(String(16), default="queued")  # queued|running|succeeded|failed
    priority: Mapped[int] = mapped_column(Integer, default=100)
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    max_attempts: Mapped[int] = mapped_column(Integer, default=3)
    run_after: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    idempotency_key: Mapped[str] = mapped_column(String(200), unique=True)
    locked_by: Mapped[str | None] = mapped_column(String(128))
    lease_expires_at: Mapped[datetime | None] = mapped_column(TS)
    heartbeat_at: Mapped[datetime | None] = mapped_column(TS)
    last_error: Mapped[str | None] = mapped_column(Text)
    result: Mapped[dict | None] = mapped_column(JSONB)
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    started_at: Mapped[datetime | None] = mapped_column(TS)
    finished_at: Mapped[datetime | None] = mapped_column(TS)
    requested_by: Mapped[str | None] = mapped_column(String(64))
    __table_args__ = (Index("ix_jobs_claim", "status", "priority", "run_after", "id"),)


class WorkerHeartbeat(Base):
    __tablename__ = "workers"
    id: Mapped[str] = mapped_column(String(128), primary_key=True)
    hostname: Mapped[str] = mapped_column(String(128))
    pid: Mapped[int] = mapped_column(Integer)
    started_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    heartbeat_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    current_job_id: Mapped[int | None] = mapped_column(BigInteger)
    is_scheduler: Mapped[bool] = mapped_column(Boolean, default=False)


class WebSession(Base):
    __tablename__ = "web_sessions"
    token_sha256: Mapped[str] = mapped_column(String(64), primary_key=True)
    username: Mapped[str] = mapped_column(String(64))
    csrf_token: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(TS, server_default=func.now())
    expires_at: Mapped[datetime] = mapped_column(TS)
