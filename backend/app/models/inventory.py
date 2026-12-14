"""Software catalogue (assets, observed software, installations) and software identity resolution.
The uploaded catalogue is the source of truth for assets and observed software."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import (ARRAY, BigInteger, Boolean, Date, Float, ForeignKey, Index, Integer, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, TimestampMixin, utcnow


class Asset(IdMixin, Base):
    __tablename__ = "asset"

    swip_asset_id: Mapped[str] = mapped_column(String(128), unique=True)
    hostname: Mapped[str] = mapped_column(String(255))
    fqdn: Mapped[str | None] = mapped_column(String(255))
    asset_type: Mapped[str] = mapped_column(String(16))                     # server | workstation | unknown
    os_name: Mapped[str | None] = mapped_column(String(255))
    os_version: Mapped[str | None] = mapped_column(String(128))
    os_family: Mapped[str | None] = mapped_column(String(32))               # windows | linux | ...
    ip_addresses: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list)
    environment: Mapped[str | None] = mapped_column(String(64))             # None = the catalogue does not say
    business_unit: Mapped[str | None] = mapped_column(String(128))
    criticality: Mapped[str | None] = mapped_column(String(16))             # critical|high|medium|low|None
    owner: Mapped[str | None] = mapped_column(String(255))
    internet_facing: Mapped[bool | None] = mapped_column(Boolean)
    location: Mapped[str | None] = mapped_column(String(128))
    swip_last_seen: Mapped[datetime | None]
    present: Mapped[bool] = mapped_column(Boolean, default=True)
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    synced_at: Mapped[datetime] = mapped_column(default=utcnow)
    removed_at: Mapped[datetime | None]
    sync_run_id: Mapped[int | None] = mapped_column(BigInteger)          # last full sync that listed it

    __table_args__ = (Index("ix_asset_type", "asset_type"), Index("ix_asset_hostname", "hostname"))


class AssetService(IdMixin, Base):
    __tablename__ = "asset_service"

    asset_id: Mapped[int] = mapped_column(ForeignKey("asset.id", ondelete="CASCADE"))
    name: Mapped[str] = mapped_column(String(255))
    display_name: Mapped[str | None] = mapped_column(String(255))
    state: Mapped[str | None] = mapped_column(String(32))
    start_mode: Mapped[str | None] = mapped_column(String(32))

    __table_args__ = (UniqueConstraint("asset_id", "name", name="uq_asset_service"),)


class SoftwareProduct(IdMixin, TimestampMixin, Base):
    """Canonical product identity. Matching requires a CPE identity (part/vendor/product)."""
    __tablename__ = "software_product"

    vendor: Mapped[str] = mapped_column(String(255))                         # display vendor
    product: Mapped[str] = mapped_column(String(255))                        # display product
    cpe_part: Mapped[str | None] = mapped_column(String(1))
    cpe_vendor: Mapped[str | None] = mapped_column(String(256))
    cpe_product: Mapped[str | None] = mapped_column(String(256))
    product_type: Mapped[str] = mapped_column(String(32), default="application")
    version_scheme: Mapped[str] = mapped_column(String(16), default="generic")   # generic | numeric
    description: Mapped[str | None] = mapped_column(Text)
    created_by: Mapped[str] = mapped_column(String(128), default="system")

    __table_args__ = (
        UniqueConstraint("cpe_part", "cpe_vendor", "cpe_product", name="uq_software_product_cpe"),
        Index("ix_software_product_cpe", "cpe_vendor", "cpe_product"),
    )


class SoftwareVersion(IdMixin, Base):
    """Product x canonical version: the unit that is matched once and propagated to all assets."""
    __tablename__ = "software_version"

    product_id: Mapped[int] = mapped_column(ForeignKey("software_product.id", ondelete="CASCADE"))
    version: Mapped[str] = mapped_column(String(128))
    cpe_update: Mapped[str] = mapped_column(String(128), default="")         # '' = not known
    created_at: Mapped[datetime] = mapped_column(default=utcnow)
    last_matched_at: Mapped[datetime | None]

    __table_args__ = (UniqueConstraint("product_id", "version", "cpe_update", name="uq_software_version"),)


class SoftwareObservation(IdMixin, Base):
    """One software identity as the catalogue lists it (raw name/version/publisher), with its resolution."""
    __tablename__ = "software_observation"

    swip_software_id: Mapped[str] = mapped_column(String(128), unique=True)
    raw_name: Mapped[str] = mapped_column(Text)
    raw_version: Mapped[str | None] = mapped_column(String(255))
    publisher: Mapped[str | None] = mapped_column(Text)
    platform: Mapped[str | None] = mapped_column(String(32))
    source_type: Mapped[str | None] = mapped_column(String(32))              # arp | msi | dpkg | rpm | ...
    attributes: Mapped[dict[str, Any]] = mapped_column(default=dict)
    name_norm: Mapped[str] = mapped_column(String(255), default="")
    publisher_norm: Mapped[str] = mapped_column(String(255), default="")
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    present: Mapped[bool] = mapped_column(Boolean, default=True)
    asset_count: Mapped[int] = mapped_column(Integer, default=0)
    server_count: Mapped[int] = mapped_column(Integer, default=0)
    workstation_count: Mapped[int] = mapped_column(Integer, default=0)
    software_version_id: Mapped[int | None] = mapped_column(ForeignKey("software_version.id", ondelete="SET NULL"))
    resolution_status: Mapped[str] = mapped_column(String(16), default="pending")
    # pending | auto | approved | needs_review | unmapped | rejected | ignored
    resolution_confidence: Mapped[float | None] = mapped_column(Float)
    resolution_method: Mapped[str | None] = mapped_column(String(32))       # rule | alias | cpe_index | analyst
    resolution_rule_id: Mapped[int | None] = mapped_column(BigInteger)
    resolution_evidence: Mapped[dict[str, Any]] = mapped_column(default=dict)
    resolved_at: Mapped[datetime | None]
    ignored_until: Mapped[datetime | None]
    changed_at: Mapped[datetime] = mapped_column(default=utcnow)             # last change seen in the catalogue
    removed_at: Mapped[datetime | None]
    sync_run_id: Mapped[int | None] = mapped_column(BigInteger)

    __table_args__ = (
        Index("ix_software_observation_status", "resolution_status"),
        Index("ix_software_observation_version", "software_version_id"),
        Index("ix_software_observation_norm", "name_norm", "publisher_norm"),
    )


class Installation(IdMixin, Base):
    """Asset x observed software (catalogue row)."""
    __tablename__ = "installation"

    asset_id: Mapped[int] = mapped_column(ForeignKey("asset.id", ondelete="CASCADE"))
    observation_id: Mapped[int] = mapped_column(ForeignKey("software_observation.id", ondelete="CASCADE"))
    install_path: Mapped[str | None] = mapped_column(Text)
    install_date: Mapped[date | None] = mapped_column(Date)
    first_seen: Mapped[datetime] = mapped_column(default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(default=utcnow)
    present: Mapped[bool] = mapped_column(Boolean, default=True)
    removed_at: Mapped[datetime | None]
    sync_run_id: Mapped[int | None] = mapped_column(BigInteger)

    __table_args__ = (
        UniqueConstraint("asset_id", "observation_id", name="uq_installation"),
        Index("ix_installation_observation_present", "observation_id", postgresql_where="present"),
    )


class SoftwareAlias(IdMixin, Base):
    """Normalised raw name (+ optional publisher) known to mean a canonical product."""
    __tablename__ = "software_alias"

    product_id: Mapped[int] = mapped_column(ForeignKey("software_product.id", ondelete="CASCADE"))
    name_norm: Mapped[str] = mapped_column(String(255))
    publisher_norm: Mapped[str] = mapped_column(String(255), default="")      # '' = any publisher
    source: Mapped[str] = mapped_column(String(16))                           # builtin | analyst
    created_by: Mapped[str] = mapped_column(String(128), default="system")
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    __table_args__ = (UniqueConstraint("name_norm", "publisher_norm", name="uq_software_alias"),)


class SoftwareMappingRule(IdMixin, TimestampMixin, Base):
    """Deterministic, reusable mapping rule (regex on normalised name/publisher)."""
    __tablename__ = "software_mapping_rule"

    name: Mapped[str] = mapped_column(String(255))
    builtin_key: Mapped[str | None] = mapped_column(String(64), unique=True)  # stable id of shipped rules
    description: Mapped[str | None] = mapped_column(Text)
    name_pattern: Mapped[str] = mapped_column(Text)                         # regex on normalised name
    publisher_pattern: Mapped[str | None] = mapped_column(Text)             # regex on normalised publisher
    platform: Mapped[str | None] = mapped_column(String(32))
    version_pattern: Mapped[str | None] = mapped_column(Text)               # regex on the raw version
    # Templates build the canonical version/update from regex groups: {n1}.. from name_pattern,
    # {v1}.. from version_pattern, {version} = cleaned raw version. Default "{version}" / "".
    version_source: Mapped[str] = mapped_column(String(8), default="version")  # version | name (raw name)
    version_template: Mapped[str | None] = mapped_column(String(128))
    update_template: Mapped[str | None] = mapped_column(String(128))
    product_id: Mapped[int] = mapped_column(ForeignKey("software_product.id", ondelete="CASCADE"))
    priority: Mapped[int] = mapped_column(Integer, default=100)              # lower runs first
    confidence: Mapped[float] = mapped_column(Float, default=0.98)
    status: Mapped[str] = mapped_column(String(16), default="active")         # active | disabled
    source: Mapped[str] = mapped_column(String(16), default="analyst")        # builtin | analyst
    created_by: Mapped[str] = mapped_column(String(128), default="system")
    approved_by: Mapped[str | None] = mapped_column(String(128))
    approved_at: Mapped[datetime | None]
    hit_count: Mapped[int] = mapped_column(Integer, default=0)
    notes: Mapped[str | None] = mapped_column(Text)


class MappingDecision(IdMixin, Base):
    """Analyst decisions and notes on observations; the review history."""
    __tablename__ = "mapping_decision"

    observation_id: Mapped[int] = mapped_column(ForeignKey("software_observation.id", ondelete="CASCADE"),
                                                index=True)
    action: Mapped[str] = mapped_column(String(16))     # approve|modify|reject|ignore|reopen|note|rule|auto
    product_id: Mapped[int | None] = mapped_column(BigInteger)
    version: Mapped[str | None] = mapped_column(String(128))
    confidence: Mapped[float | None] = mapped_column(Float)
    rule_id: Mapped[int | None] = mapped_column(BigInteger)
    previous: Mapped[dict[str, Any]] = mapped_column(default=dict)
    actor: Mapped[str] = mapped_column(String(128))
    notes: Mapped[str | None] = mapped_column(Text)
    created_at: Mapped[datetime] = mapped_column(default=utcnow)


class SwipSyncState(Base):
    __tablename__ = "swip_sync_state"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    last_sequence: Mapped[int | None] = mapped_column(BigInteger)
    last_full_sync_at: Mapped[datetime | None]
    last_incremental_at: Mapped[datetime | None]
    last_success_at: Mapped[datetime | None]
    last_attempt_at: Mapped[datetime | None]
    inventory_as_of: Mapped[datetime | None]                               # the catalogue file's timestamp
    status: Mapped[str] = mapped_column(String(16), default="never")       # never|ok|failed|running
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str | None] = mapped_column(Text)
    last_error_code: Mapped[str | None] = mapped_column(String(64))
    swip_version: Mapped[str | None] = mapped_column(String(64))


class SwipSyncRun(IdMixin, Base):
    __tablename__ = "swip_sync_run"

    kind: Mapped[str] = mapped_column(String(16))                          # full | incremental
    status: Mapped[str] = mapped_column(String(16), default="running")
    started_at: Mapped[datetime] = mapped_column(default=utcnow)
    finished_at: Mapped[datetime | None]
    from_sequence: Mapped[int | None] = mapped_column(BigInteger)
    to_sequence: Mapped[int | None] = mapped_column(BigInteger)
    events: Mapped[int] = mapped_column(Integer, default=0)
    stats: Mapped[dict[str, Any]] = mapped_column(default=dict)
    error: Mapped[str | None] = mapped_column(Text)
