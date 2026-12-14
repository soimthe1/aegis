"""Provider interface. A provider fetches, validates, stores and exports one source.

Adding a source (Microsoft, Red Hat, OSV, GHSA ...) means one module with a Provider subclass,
a `providers.<name>` config section and an entry in providers/__init__.py:REGISTRY.
Incremental sources subclass Provider directly (see nvd.py); full-file sources subclass
SnapshotProvider and implement only `validate_file` (see kev.py, epss.py).
"""
from __future__ import annotations

import gzip
import hashlib
import logging
import os
import shutil
import uuid
from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import ClassVar, Iterator, Literal

from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import Settings
from ..http import Http
from ..manifest import sha256_file
from ..models import Snapshot, SyncRun

log = logging.getLogger(__name__)


class ProviderValidationError(ValueError):
    """Source data failed validation; nothing from it is stored or shipped."""


@dataclass
class Chunk:
    """One unit of fetched data. Incremental: a page of records. Snapshot: one validated file."""

    records: list[dict] = field(default_factory=list)
    file: Path | None = None
    meta: dict = field(default_factory=dict)  # snapshot: dataset_version, to_state, records, sha256, size
    cursor: datetime | None = None  # everything with source time <= cursor is complete after this chunk


@dataclass
class StoreResult:
    new: int = 0
    modified: int = 0
    unchanged: int = 0
    drift: int = 0

    def add(self, other: "StoreResult") -> None:
        self.new += other.new
        self.modified += other.modified
        self.unchanged += other.unchanged
        self.drift += other.drift


@dataclass
class Selection:
    """What a bundle wants from an incremental provider: source time in (from_state, to_state],
    plus records whose stored content changed after local change counter changed_since (late NVD
    arrivals, reconciliation repairs). from_state None means "since the beginning" (baseline)."""

    from_state: datetime | None
    to_state: datetime
    changed_since: int | None


@dataclass
class Export:
    files: list[dict]
    record_counts: dict
    from_state: dict | None
    to_state: dict
    dataset_version: str


class Provider(ABC):
    name: ClassVar[str]
    coverage: ClassVar[Literal["incremental", "snapshot"]]
    schema: ClassVar[str]
    schema_version: ClassVar[str]

    def __init__(self, settings: Settings, http: Http | None = None) -> None:
        self.settings = settings
        self.conf = getattr(settings.cfg.providers, self.name)
        self._http = http

    @property
    def http(self) -> Http:
        """Created on first use: exports and fixture mode never need a network client."""
        if self._http is None:
            self._http = Http(timeout=self.conf.timeout_seconds, max_retries=self.conf.max_retries,
                              backoff=self.conf.backoff_seconds, min_interval=self.min_interval())
        return self._http

    def close(self) -> None:
        if self._http is not None:
            self._http.close()

    @property
    def http_retries(self) -> int:
        return self._http.retries if self._http is not None else 0

    def min_interval(self) -> float:
        return 0.0

    @property
    def source(self) -> str:
        return getattr(self.conf, "base_url", None) or self.conf.url

    @abstractmethod
    def fetch_baseline(self) -> Iterator[Chunk]:
        """The provider's complete dataset."""

    @abstractmethod
    def fetch_incremental(self, cursor: datetime | None) -> Iterator[Chunk]:
        """Changes since cursor (snapshot providers: the full current dataset)."""

    @abstractmethod
    def validate(self, chunk: Chunk) -> None:
        """Raise ProviderValidationError if anything in the chunk is malformed."""

    @abstractmethod
    def store(self, session: Session, chunk: Chunk, run: SyncRun, reconcile: bool = False) -> StoreResult:
        ...

    @abstractmethod
    def write_data_files(self, session: Session, out_dir: Path, selection: Selection | None) -> Export:
        """Write data/<provider>/... files under out_dir and describe them for the manifest."""

    def manifest_entry(self, export: Export) -> dict:
        return {
            "required": self.conf.required,
            "source": self.source,
            "schema": self.schema,
            "schema_version": self.schema_version,
            "coverage": self.coverage,
            "from_state": export.from_state,
            "to_state": export.to_state,
            "dataset_version": export.dataset_version,
            "record_counts": export.record_counts,
        }


class SnapshotProvider(Provider):
    """A provider whose dataset is one file, shipped complete in every bundle."""

    coverage = "snapshot"
    bundle_file: ClassVar[str]
    media_type: ClassVar[str]

    @abstractmethod
    def validate_file(self, path: Path) -> dict:
        """Validate the file; return {dataset_version, to_state, records}. Raise ProviderValidationError."""

    def fetch_baseline(self) -> Iterator[Chunk]:
        tmp_dir = self.settings.work_dir / "downloads"
        tmp_dir.mkdir(parents=True, exist_ok=True)
        tmp = tmp_dir / f"{self.name}-{uuid.uuid4().hex}"
        raw = tmp.with_suffix(".download")
        try:
            if self.conf.mode == "fixture":
                shutil.copyfile(self.settings.path(self.conf.fixture_path), raw)
            else:
                self.http.download(self.conf.url, raw)
            with raw.open("rb") as fh:
                gz = fh.read(2) == b"\x1f\x8b"
            if gz:  # store the decompressed file: the contract ships it decompressed
                try:
                    with gzip.open(raw, "rb") as src, tmp.open("wb") as dst:
                        shutil.copyfileobj(src, dst, 1 << 20)
                except (OSError, EOFError) as exc:
                    raise ProviderValidationError(f"{self.name}: corrupt gzip download ({exc})") from None
                raw.unlink()
            else:
                raw.replace(tmp)
            yield Chunk(file=tmp)
        finally:
            for p in (raw, tmp):
                if p.exists():
                    p.unlink()

    def fetch_incremental(self, cursor: datetime | None) -> Iterator[Chunk]:
        return self.fetch_baseline()

    def validate(self, chunk: Chunk) -> None:
        assert chunk.file is not None
        try:
            meta = self.validate_file(chunk.file)
        except (UnicodeDecodeError, OSError, EOFError, gzip.BadGzipFile) as exc:
            raise ProviderValidationError(f"{self.name}: unreadable data ({exc})") from None
        meta["sha256"] = sha256_file(chunk.file)
        meta["size"] = chunk.file.stat().st_size
        chunk.meta = meta

    def _dir(self) -> Path:
        d = self.settings.snapshot_dir / self.name
        d.mkdir(parents=True, exist_ok=True)
        return d

    def store(self, session: Session, chunk: Chunk, run: SyncRun, reconcile: bool = False) -> StoreResult:
        m = chunk.meta
        existing = session.scalars(select(Snapshot).where(
            Snapshot.provider == self.name, Snapshot.dataset_version == m["dataset_version"])).first()
        if existing and existing.sha256 == m["sha256"] and existing.file_present:
            return StoreResult(unchanged=1)
        safe_version = "".join(c if c.isalnum() or c in "._-" else "_" for c in m["dataset_version"])
        file_name = f"{safe_version}-{m['sha256'][:12]}{Path(self.bundle_file).suffix}"
        shutil.move(str(chunk.file), self._dir() / file_name)
        result = StoreResult(new=1) if existing is None else StoreResult(modified=1)
        if existing is None:
            existing = Snapshot(provider=self.name, dataset_version=m["dataset_version"])
            session.add(existing)
        elif existing.sha256 != m["sha256"]:
            log.warning("snapshot republished with the same version but different content",
                        extra={"provider": self.name, "dataset_version": m["dataset_version"]})
        existing.to_state, existing.file_name, existing.sha256 = m["to_state"], file_name, m["sha256"]
        existing.size, existing.records, existing.sync_run_id = m["size"], m["records"], run.id
        existing.file_present = True
        existing.fetched_at = datetime.now().astimezone()
        session.flush()
        self._prune(session)
        return result

    def _prune(self, session: Session) -> None:
        """Keep the newest keep_snapshots files; rows stay as history."""
        rows = session.scalars(select(Snapshot).where(Snapshot.provider == self.name, Snapshot.file_present)
                               .order_by(Snapshot.fetched_at.desc())).all()
        for old in rows[self.conf.keep_snapshots:]:
            path = self._dir() / old.file_name
            if path.exists():
                path.unlink()
            old.file_present = False

    def latest(self, session: Session) -> Snapshot | None:
        return session.scalars(select(Snapshot).where(Snapshot.provider == self.name, Snapshot.file_present)
                               .order_by(Snapshot.fetched_at.desc()).limit(1)).first()

    def write_data_files(self, session: Session, out_dir: Path, selection: Selection | None) -> Export:
        snap = self.latest(session)
        if snap is None:
            raise ProviderValidationError(f"{self.name}: no snapshot stored yet - run a sync first")
        src = self._dir() / snap.file_name
        rel = f"data/{self.name}/{self.bundle_file}"
        dest = out_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(src, dest)
        digest = sha256_file(dest)
        if digest != snap.sha256:
            raise ProviderValidationError(f"{self.name}: stored snapshot {snap.file_name} is corrupted (sha256 mismatch)")
        meta = self.validate_file(dest)  # re-validate exactly what ships
        if meta["records"] != snap.records:
            raise ProviderValidationError(f"{self.name}: record count changed on disk")
        files = [{"path": rel, "provider": self.name, "sha256": digest, "size": os.path.getsize(dest),
                  "records": snap.records, "media_type": self.media_type}]
        return Export(files=files, record_counts={"total": snap.records}, from_state=None,
                      to_state=snap.to_state, dataset_version=snap.dataset_version)


def sha256_text(s: str) -> str:
    return hashlib.sha256(s.encode("utf-8")).hexdigest()
