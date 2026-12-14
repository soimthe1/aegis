"""Manifest, file naming and checksum formats of contract offline-bundle-v1."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from . import __version__
from .config import CONTRACT_SCHEMA

CONTRACT = "pg-vuln-bundle"
CONTRACT_VERSION = "1.0"
CONTRACT_MAJOR = 1
PRODUCER_NAME = "aegis-aggregator"
DATE_TIME_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z$")
FILE_NAME_RE = re.compile(r"^vulnbundle-(\d{8})-(\d{6,})-(baseline|delta)-c(\d+)(-part(\d{2})of(\d{2}))?\.7z$")


class ManifestError(ValueError):
    pass


def utc_iso(dt: datetime) -> str:
    """UTC ISO-8601 with a Z suffix; milliseconds kept only when present."""
    dt = dt.astimezone(timezone.utc)
    if dt.microsecond:
        return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def bundle_file_name(created_at: datetime, sequence: int, bundle_type: str) -> str:
    # Contract 1.0 producers emit one segment, so there is never a -partNNofMM suffix.
    return f"vulnbundle-{created_at.astimezone(timezone.utc):%Y%m%d}-{sequence:06d}-{bundle_type}-c{CONTRACT_MAJOR}.7z"


def build_manifest(*, bundle_id: str, bundle_type: str, sequence: int, previous_sequence: int | None,
                   baseline_id: str, baseline_sequence: int, created_at: datetime, producer_id: str,
                   providers: dict, files: list[dict], recovery: dict | None = None) -> dict:
    return {
        "contract": CONTRACT,
        "contract_version": CONTRACT_VERSION,
        "bundle_id": bundle_id,
        "bundle_type": bundle_type,
        "recovery": recovery or {"is_recovery": False, "reason": None, "covers_sequences": []},
        "sequence": sequence,
        "previous_sequence": previous_sequence,
        "baseline": {"baseline_id": baseline_id, "baseline_sequence": baseline_sequence},
        "segment": {"index": 1, "count": 1, "set_id": bundle_id},
        "created_at": created_at.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "producer": {"id": producer_id, "name": PRODUCER_NAME, "version": __version__},
        "providers": providers,
        "files": files,
    }


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = json.loads(Path(CONTRACT_SCHEMA).read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def validate_manifest(manifest: dict) -> None:
    """JSON Schema validation plus the contract rules the schema cannot express."""
    errors = sorted(_validator().iter_errors(manifest), key=lambda e: list(e.path))
    if errors:
        raise ManifestError("; ".join(f"{'/'.join(map(str, e.path)) or '<root>'}: {e.message}" for e in errors[:10]))
    # date-time format needs an optional jsonschema extra; check it here instead.
    if not DATE_TIME_RE.match(manifest["created_at"]):
        raise ManifestError("created_at must be UTC ISO-8601 with Z")
    if manifest["segment"]["set_id"] != manifest["bundle_id"]:
        raise ManifestError("segment.set_id must equal bundle_id")
    if manifest["bundle_type"] == "baseline" and manifest["baseline"]["baseline_id"] != manifest["bundle_id"]:
        raise ManifestError("a baseline must name itself in baseline.baseline_id")
    paths = [f["path"] for f in manifest["files"]]
    if len(paths) != len(set(paths)):
        raise ManifestError("files[] lists a path more than once")
    single = manifest["segment"]["count"] == 1  # segmented sets count records across all segments
    for name, p in manifest["providers"].items():
        shipped = sum(f["records"] for f in manifest["files"] if f["provider"] == name)
        if single and p["record_counts"]["total"] != shipped:
            raise ManifestError(f"providers.{name}.record_counts.total {p['record_counts']['total']} != files {shipped}")
        if p["coverage"] == "snapshot" and p["from_state"] is not None:
            raise ManifestError(f"providers.{name}: snapshot from_state must be null")
    for f in manifest["files"]:
        if f["provider"] not in manifest["providers"] or not f["path"].startswith(f"data/{f['provider']}/"):
            raise ManifestError(f"{f['path']}: provider mismatch")


def manifest_bytes(manifest: dict) -> bytes:
    """The exact bytes written to manifest.json and signed."""
    return (json.dumps(manifest, indent=2, ensure_ascii=False) + "\n").encode("utf-8")


def sha256_file(path: Path, chunk: int = 1 << 20) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        while block := fh.read(chunk):
            h.update(block)
    return h.hexdigest()


def checksums_text(entries: list[tuple[str, str]]) -> str:
    """sha256sum format: '<64 hex><two spaces><path>' per line."""
    return "".join(f"{digest}  {path}\n" for path, digest in entries)


def parse_checksums(text: str) -> dict[str, str]:
    out = {}
    for line in text.splitlines():
        m = re.fullmatch(r"([0-9a-f]{64}) [ *](.+)", line)
        if not m:
            raise ManifestError(f"checksums.sha256: bad line {line!r}")
        out[m.group(2)] = m.group(1)
    return out
