"""Vulnerability knowledge base: global truth imported from signed bundles. Never edited by users."""
from __future__ import annotations

from datetime import date, datetime
from typing import Any

from sqlalchemy import (ARRAY, BigInteger, Boolean, Date, Float, ForeignKey, Index, Integer, Numeric, String, Text,
                        UniqueConstraint)
from sqlalchemy.orm import Mapped, mapped_column

from app.models.base import Base, IdMixin, utcnow


class Vulnerability(IdMixin, Base):
    __tablename__ = "vulnerability"

    cve_id: Mapped[str] = mapped_column(String(32), unique=True)
    source_identifier: Mapped[str | None] = mapped_column(String(128))
    vuln_status: Mapped[str] = mapped_column(String(32))            # NVD vulnStatus, verbatim
    is_rejected: Mapped[bool] = mapped_column(Boolean, default=False)
    title: Mapped[str | None] = mapped_column(Text)                 # source-provided name only (CISA), never invented
    description: Mapped[str] = mapped_column(Text, default="")
    published: Mapped[datetime | None]
    last_modified: Mapped[datetime]                                 # source lastModified of current revision
    cvss_version: Mapped[str | None] = mapped_column(String(8))
    cvss_score: Mapped[float | None] = mapped_column(Numeric(3, 1))
    cvss_vector: Mapped[str | None] = mapped_column(String(256))
    cvss_source: Mapped[str | None] = mapped_column(String(128))
    severity: Mapped[str] = mapped_column(String(16), default="unknown")   # critical|high|medium|low|none|unknown
    cwe_ids: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    applicability_status: Mapped[str] = mapped_column(String(16), default="not_analyzed")  # analyzed|partial|not_analyzed
    kev: Mapped[bool] = mapped_column(Boolean, default=False)
    kev_date_added: Mapped[date | None] = mapped_column(Date)
    epss: Mapped[float | None] = mapped_column(Float)
    epss_percentile: Mapped[float | None] = mapped_column(Float)
    epss_date: Mapped[date | None] = mapped_column(Date)
    content_hash: Mapped[str] = mapped_column(String(64))           # of the current revision's raw record
    current_revision_id: Mapped[int | None] = mapped_column(BigInteger)
    revision_count: Mapped[int] = mapped_column(Integer, default=0)
    first_ingested_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)

    __table_args__ = (
        Index("ix_vulnerability_severity", "severity"),
        Index("ix_vulnerability_last_modified", "last_modified"),
        Index("ix_vulnerability_kev_true", "kev", postgresql_where="kev"),
    )


class VulnerabilityRevision(IdMixin, Base):
    """Every distinct source version of a CVE as it arrived. Raw JSON kept for provenance,
    re-normalisation and rollback."""
    __tablename__ = "vulnerability_revision"

    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"))
    revision: Mapped[int] = mapped_column(Integer)
    source_last_modified: Mapped[datetime]
    content_hash: Mapped[str] = mapped_column(String(64))
    raw: Mapped[dict[str, Any] | None]
    bundle_id: Mapped[str | None] = mapped_column(String(36))
    import_id: Mapped[int | None] = mapped_column(BigInteger)
    ingested_at: Mapped[datetime] = mapped_column(default=utcnow)
    change_summary: Mapped[dict[str, Any]] = mapped_column(default=dict)
    previous_revision_id: Mapped[int | None] = mapped_column(BigInteger)

    __table_args__ = (UniqueConstraint("vulnerability_id", "revision"),
                      Index("ix_vulnerability_revision_import", "import_id"))


class CvssMetric(IdMixin, Base):
    __tablename__ = "cvss_metric"

    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"), index=True)
    version: Mapped[str] = mapped_column(String(8))
    source: Mapped[str | None] = mapped_column(String(128))
    type: Mapped[str | None] = mapped_column(String(16))           # Primary | Secondary
    base_score: Mapped[float | None] = mapped_column(Numeric(3, 1))
    base_severity: Mapped[str | None] = mapped_column(String(16))
    vector: Mapped[str | None] = mapped_column(String(256))
    exploitability_score: Mapped[float | None] = mapped_column(Numeric(3, 1))
    impact_score: Mapped[float | None] = mapped_column(Numeric(3, 1))


class VulnerabilityReference(IdMixin, Base):
    __tablename__ = "vulnerability_reference"

    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"), index=True)
    url: Mapped[str] = mapped_column(Text)
    source: Mapped[str | None] = mapped_column(String(128))
    tags: Mapped[list[str]] = mapped_column(ARRAY(String(64)), default=list)


class AffectedConfiguration(IdMixin, Base):
    """One NVD configuration. `shape` says how the matching engine may use it."""
    __tablename__ = "affected_configuration"

    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"), index=True)
    config_index: Mapped[int] = mapped_column(Integer)
    operator: Mapped[str] = mapped_column(String(8), default="OR")
    shape: Mapped[str] = mapped_column(String(16))                 # or | and_platform | unsupported
    unsupported_reason: Mapped[str | None] = mapped_column(Text)
    platforms: Mapped[list[Any]] = mapped_column(default=list)     # non-vulnerable "running on" criteria
    raw: Mapped[dict[str, Any]]


class CpeMatch(IdMixin, Base):
    """A vulnerable cpeMatch criterion, parsed. (part, vendor, product) is the narrowing index."""
    __tablename__ = "cpe_match"

    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"), index=True)
    configuration_id: Mapped[int] = mapped_column(ForeignKey("affected_configuration.id", ondelete="CASCADE"))
    node_index: Mapped[int] = mapped_column(Integer)
    criteria: Mapped[str] = mapped_column(Text)
    match_criteria_id: Mapped[str | None] = mapped_column(String(64))
    part: Mapped[str] = mapped_column(String(1))
    vendor: Mapped[str] = mapped_column(String(256))
    product: Mapped[str] = mapped_column(String(256))
    version: Mapped[str] = mapped_column(String(128))              # '*', '-' or a specific version
    update: Mapped[str] = mapped_column(String(128), default="*")
    target_sw: Mapped[str] = mapped_column(String(128), default="*")
    version_start_including: Mapped[str | None] = mapped_column(String(128))
    version_start_excluding: Mapped[str | None] = mapped_column(String(128))
    version_end_including: Mapped[str | None] = mapped_column(String(128))
    version_end_excluding: Mapped[str | None] = mapped_column(String(128))

    __table_args__ = (Index("ix_cpe_match_pvp", "part", "vendor", "product"),)


class CpeProduct(Base):
    """Distinct CPE products known from the knowledge base; drives identity suggestions."""
    __tablename__ = "cpe_product"

    part: Mapped[str] = mapped_column(String(1), primary_key=True)
    vendor: Mapped[str] = mapped_column(String(256), primary_key=True)
    product: Mapped[str] = mapped_column(String(256), primary_key=True)
    cve_count: Mapped[int] = mapped_column(Integer, default=0)

    __table_args__ = (Index("ix_cpe_product_product", "product"),)


class CnaAffected(IdMixin, Base):
    """CNA-supplied affected product data (CVE 5 'affected'), used only to raise review items."""
    __tablename__ = "cna_affected"

    vulnerability_id: Mapped[int] = mapped_column(ForeignKey("vulnerability.id", ondelete="CASCADE"), index=True)
    source: Mapped[str | None] = mapped_column(String(128))
    vendor: Mapped[str] = mapped_column(Text)
    product: Mapped[str] = mapped_column(Text)
    vendor_norm: Mapped[str] = mapped_column(String(256))
    product_norm: Mapped[str] = mapped_column(String(256))
    versions: Mapped[list[Any]] = mapped_column(default=list)

    __table_args__ = (Index("ix_cna_affected_norm", "vendor_norm", "product_norm"),)


class KevEntry(Base):
    __tablename__ = "kev_entry"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    vendor_project: Mapped[str | None] = mapped_column(Text)
    product: Mapped[str | None] = mapped_column(Text)
    vulnerability_name: Mapped[str | None] = mapped_column(Text)
    date_added: Mapped[date | None] = mapped_column(Date)
    short_description: Mapped[str | None] = mapped_column(Text)
    required_action: Mapped[str | None] = mapped_column(Text)
    due_date: Mapped[date | None] = mapped_column(Date)
    known_ransomware_use: Mapped[str | None] = mapped_column(String(32))
    notes: Mapped[str | None] = mapped_column(Text)
    cwes: Mapped[list[str]] = mapped_column(ARRAY(String(32)), default=list)
    catalog_version: Mapped[str] = mapped_column(String(32))
    present: Mapped[bool] = mapped_column(Boolean, default=True)
    removed_at: Mapped[datetime | None]
    first_seen_at: Mapped[datetime] = mapped_column(default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)
    raw: Mapped[dict[str, Any]]


class KevEntryHistory(IdMixin, Base):
    __tablename__ = "kev_entry_history"

    cve_id: Mapped[str] = mapped_column(String(32), index=True)
    change: Mapped[str] = mapped_column(String(16))                # added | updated | removed
    catalog_version: Mapped[str] = mapped_column(String(32))
    import_id: Mapped[int | None] = mapped_column(BigInteger)
    at: Mapped[datetime] = mapped_column(default=utcnow)
    raw: Mapped[dict[str, Any] | None]


class EpssScore(Base):
    __tablename__ = "epss_score"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    epss: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)
    score_date: Mapped[date] = mapped_column(Date)
    model_version: Mapped[str | None] = mapped_column(String(32))


class EpssHistory(Base):
    """EPSS history, kept only for CVEs that have exposures (the full daily corpus would be ~100M rows/year)."""
    __tablename__ = "epss_history"

    cve_id: Mapped[str] = mapped_column(String(32), primary_key=True)
    score_date: Mapped[date] = mapped_column(Date, primary_key=True)
    epss: Mapped[float] = mapped_column(Float)
    percentile: Mapped[float] = mapped_column(Float)


class SourceState(Base):
    """Latest imported state per provider (dataset version / cursor)."""
    __tablename__ = "source_state"

    provider: Mapped[str] = mapped_column(String(32), primary_key=True)
    coverage: Mapped[str] = mapped_column(String(16))
    producer_id: Mapped[str | None] = mapped_column(String(64))
    dataset_version: Mapped[str | None] = mapped_column(String(64))
    to_state: Mapped[dict[str, Any] | None]
    last_bundle_id: Mapped[str | None] = mapped_column(String(36))
    last_import_id: Mapped[int | None] = mapped_column(BigInteger)
    source_created_at: Mapped[datetime | None]                     # created_at of the bundle that set it
    updated_at: Mapped[datetime] = mapped_column(default=utcnow)


class CoverageInterval(IdMixin, Base):
    """(from_ts, to_ts] covered by one imported bundle for an incremental provider. NULL from = baseline."""
    __tablename__ = "coverage_interval"

    provider: Mapped[str] = mapped_column(String(32))
    producer_id: Mapped[str] = mapped_column(String(64))
    from_ts: Mapped[datetime | None]
    to_ts: Mapped[datetime]
    bundle_id: Mapped[str] = mapped_column(String(36))
    sequence: Mapped[int] = mapped_column(BigInteger)
    import_id: Mapped[int | None] = mapped_column(BigInteger)
    active: Mapped[bool] = mapped_column(Boolean, default=True)    # false after a rollback
    created_at: Mapped[datetime] = mapped_column(default=utcnow)

    __table_args__ = (Index("ix_coverage_interval_provider", "provider", "producer_id"),)


class VulnerabilityChange(IdMixin, Base):
    """What one import changed; the input of matching stream A and of 'changed since last bundle'."""
    __tablename__ = "vulnerability_change"

    import_id: Mapped[int] = mapped_column(BigInteger, index=True)
    vulnerability_id: Mapped[int] = mapped_column(BigInteger, index=True)
    kind: Mapped[str] = mapped_column(String(24))                  # new|modified|rejected|kev_added|kev_removed|epss
    detail: Mapped[dict[str, Any]] = mapped_column(default=dict)
