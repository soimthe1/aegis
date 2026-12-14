"""Manifest validation: the contract JSON schema plus the semantic rules the schema cannot express."""
from __future__ import annotations

import json
import re
import uuid
from dataclasses import dataclass
from datetime import datetime
from functools import lru_cache
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

from app.bundles.errors import BundleRejected

SUPPORTED_MAJOR = 1
SUPPORTED_PROVIDERS = {"nvd": "incremental", "kev": "snapshot", "epss": "snapshot"}
SCHEMA_PATH = Path(__file__).parent / "contract" / "offline-bundle-v1.schema.json"
FILENAME = re.compile(r"^vulnbundle-(\d{8})-(\d{6})-(baseline|delta)-c(\d+)(?:-part(\d{2})of(\d{2}))?\.7z$")


@lru_cache(maxsize=1)
def _validator() -> Draft202012Validator:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    return Draft202012Validator(schema, format_checker=FormatChecker())


def parse_ts(value: str) -> datetime:
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError("timestamp without time zone")
    return dt


@dataclass
class ManifestCheck:
    manifest: dict
    created_at: datetime
    providers: dict[str, dict]          # supported providers to import
    skipped_providers: list[str]        # unknown optional providers
    warnings: list[str]


def validate_manifest(raw: bytes) -> ManifestCheck:
    try:
        manifest = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise BundleRejected("MANIFEST_INVALID", f"manifest.json is not valid UTF-8 JSON: {exc}") from exc
    if not isinstance(manifest, dict):
        raise BundleRejected("MANIFEST_INVALID", "manifest.json must be a JSON object")

    # Version first, so a future major gets the right message instead of schema noise.
    version = str(manifest.get("contract_version", ""))
    major = version.split(".", 1)[0]
    if manifest.get("contract") != "pg-vuln-bundle" or not major.isdigit():
        raise BundleRejected("MANIFEST_INVALID", "manifest is not a pg-vuln-bundle manifest")
    if int(major) != SUPPORTED_MAJOR:
        raise BundleRejected("CONTRACT_UNSUPPORTED", f"bundle contract version {version} unsupported "
                             f"(this application reads {SUPPORTED_MAJOR}.x)", contract_version=version)

    errors = sorted(_validator().iter_errors(manifest), key=lambda e: list(e.absolute_path))
    if errors:
        shown = "; ".join(f"{'/'.join(str(p) for p in e.absolute_path) or '(root)'}: {e.message}" for e in errors[:5])
        raise BundleRejected("MANIFEST_INVALID", f"manifest does not match the contract schema: {shown}",
                             error_count=len(errors))

    warnings: list[str] = []
    try:
        created_at = parse_ts(manifest["created_at"])
        uuid.UUID(manifest["bundle_id"])
        uuid.UUID(manifest["baseline"]["baseline_id"])
    except ValueError as exc:
        raise BundleRejected("MANIFEST_INVALID", f"manifest field invalid: {exc}") from exc

    seg = manifest["segment"]
    if seg["index"] > seg["count"]:
        raise BundleRejected("MANIFEST_INVALID", f"segment index {seg['index']} > count {seg['count']}")
    if seg["set_id"] != manifest["bundle_id"]:
        raise BundleRejected("MANIFEST_INVALID", "segment.set_id must equal bundle_id")
    prev = manifest["previous_sequence"]
    if prev is not None and prev >= manifest["sequence"]:
        raise BundleRejected("MANIFEST_INVALID", "previous_sequence must be lower than sequence")
    if manifest["bundle_type"] == "baseline" and manifest["baseline"]["baseline_id"] != manifest["bundle_id"]:
        raise BundleRejected("MANIFEST_INVALID", "a baseline must name itself in baseline.baseline_id")

    providers: dict[str, dict] = {}
    skipped: list[str] = []
    for name, info in manifest["providers"].items():
        expected = SUPPORTED_PROVIDERS.get(name)
        if expected is None:
            if info["required"]:
                raise BundleRejected("PROVIDER_UNSUPPORTED", f"bundle requires provider {name!r}, which this "
                                     "version cannot import", provider=name)
            skipped.append(name)
            warnings.append(f"optional provider {name!r} is not supported and was skipped")
            continue
        if info["coverage"] != expected:
            raise BundleRejected("MANIFEST_INVALID", f"provider {name} must use coverage {expected!r}")
        if expected == "incremental":
            try:
                parse_ts(info["to_state"]["last_modified"])
                if manifest["bundle_type"] == "baseline":
                    if info["from_state"] is not None:
                        raise ValueError("a baseline has from_state null")
                else:
                    if not info["from_state"]:
                        raise ValueError("a delta needs from_state")
                    if parse_ts(info["from_state"]["last_modified"]) > parse_ts(info["to_state"]["last_modified"]):
                        raise ValueError("from_state is after to_state")
            except (KeyError, TypeError, ValueError) as exc:
                raise BundleRejected("MANIFEST_INVALID", f"providers.{name} state invalid: {exc}") from exc
        providers[name] = info

    paths = [f["path"] for f in manifest["files"]]
    if len(paths) != len(set(paths)):
        raise BundleRejected("MANIFEST_INVALID", "files[] lists a path twice")
    totals: dict[str, int] = {}
    for f in manifest["files"]:
        if f["provider"] not in manifest["providers"]:
            raise BundleRejected("MANIFEST_INVALID", f"{f['path']} names unknown provider {f['provider']!r}")
        if not f["path"].startswith(f"data/{f['provider']}/"):
            raise BundleRejected("MANIFEST_INVALID", f"{f['path']} is not under data/{f['provider']}/")
        totals[f["provider"]] = totals.get(f["provider"], 0) + f["records"]
    for name, info in manifest["providers"].items():
        if seg["count"] == 1 and totals.get(name, 0) != info["record_counts"]["total"]:
            raise BundleRejected("COUNT_MISMATCH", f"provider {name}: files hold {totals.get(name, 0)} records, "
                                 f"record_counts.total says {info['record_counts']['total']}")
    return ManifestCheck(manifest, created_at, providers, skipped, warnings)


def check_filename(file_name: str, manifest: dict) -> list[str]:
    """Reject disagreement in sequence/type/segment; a non-standard name is only a warning."""
    m = FILENAME.match(file_name)
    if not m:
        return [f"file name {file_name!r} does not follow the contract naming pattern"]
    _, seq, kind, _major, part, of = m.groups()
    seg = manifest["segment"]
    if int(seq) != manifest["sequence"] or kind != manifest["bundle_type"]:
        raise BundleRejected("FILENAME_MISMATCH", f"file name says {kind} #{int(seq)}, signed manifest says "
                             f"{manifest['bundle_type']} #{manifest['sequence']}")
    if part and (int(part) != seg["index"] or int(of) != seg["count"]):
        raise BundleRejected("FILENAME_MISMATCH", f"file name says part {part} of {of}, manifest says "
                             f"{seg['index']} of {seg['count']}")
    if not part and seg["count"] != 1:
        raise BundleRejected("FILENAME_MISMATCH", "segmented bundle without -partNNofMM in its file name")
    return []
