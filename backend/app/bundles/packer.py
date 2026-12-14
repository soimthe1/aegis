"""
Minimal contract-conformant bundle writer, used ONLY by the tests in this repository.
Real bundles come from the aggregator (aggregator/); this module shares no code
with it and exists so the import pipeline can be exercised with real signed archives offline.
"""
from __future__ import annotations

import base64
import hashlib
import json
import tempfile
import uuid
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from app.bundles.archive import SevenZip

NVD_LINES_PER_FILE = 5000


def generate_key() -> tuple[str, str]:
    """(private seed b64, public key b64)."""
    from cryptography.hazmat.primitives import serialization
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                             serialization.NoEncryption())
    public = key.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)
    return base64.b64encode(seed).decode(), base64.b64encode(public).decode()


def _iso(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


@dataclass
class BundleSpec:
    sequence: int
    bundle_type: str = "delta"                    # baseline | delta
    previous_sequence: int | None = None
    bundle_id: str = field(default_factory=lambda: str(uuid.uuid4()))
    baseline_id: str | None = None                # defaults to bundle_id for a baseline
    baseline_sequence: int | None = None
    producer_id: str = "test-aggregator"
    created_at: datetime = field(default_factory=lambda: datetime.now(timezone.utc))
    nvd_records: list[dict] | None = None         # list of {"cve": {...}}
    nvd_from: datetime | None = None
    nvd_to: datetime | None = None
    kev_catalog: dict | None = None
    epss_csv: str | None = None                   # full CSV text including the '#model_version' line
    recovery_reason: str | None = None
    covers_sequences: list[int] = field(default_factory=list)


def build_bundle(spec: BundleSpec, out_dir: Path, *, seed_b64: str, key_id: str, tool: SevenZip,
                 tamper=None, edit_manifest=None, file_name: str | None = None) -> Path:
    """Write <out_dir>/vulnbundle-....7z.
    Test hooks: `edit_manifest(dict)` changes the manifest before signing; `tamper(stage_dir)`
    corrupts content after signing."""
    seed = base64.b64decode(seed_b64)
    key = Ed25519PrivateKey.from_private_bytes(seed)
    out_dir.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="pgvm-pack-") as tmp:
        stage = Path(tmp)
        files: list[dict] = []
        providers: dict[str, dict] = {}

        def add(rel: str, data: bytes, provider: str, records: int, media: str):
            path = stage / rel
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            files.append({"path": rel, "provider": provider, "sha256": hashlib.sha256(data).hexdigest(),
                          "size": len(data), "records": records, "media_type": media})

        if spec.nvd_records is not None:
            recs = sorted(spec.nvd_records, key=lambda r: (r["cve"]["lastModified"], r["cve"]["id"]))
            for i in range(0, max(len(recs), 1), NVD_LINES_PER_FILE):
                chunk = recs[i:i + NVD_LINES_PER_FILE]
                if not chunk and i:
                    break
                body = "".join(json.dumps(r, separators=(",", ":")) + "\n" for r in chunk).encode()
                add(f"data/nvd/cve-{i // NVD_LINES_PER_FILE + 1:06d}.ndjson", body, "nvd", len(chunk),
                    "application/x-ndjson")
            to_ts = spec.nvd_to or spec.created_at
            providers["nvd"] = {
                "required": True, "source": "https://services.nvd.nist.gov/rest/json/cves/2.0",
                "schema": "nvd-cve-api", "schema_version": "2.0", "coverage": "incremental",
                "from_state": None if spec.bundle_type == "baseline" else {"last_modified": _iso(spec.nvd_from)},
                "to_state": {"last_modified": _iso(to_ts)}, "dataset_version": _iso(to_ts),
                "record_counts": {"total": len(recs)},
            }
        if spec.kev_catalog is not None:
            body = json.dumps(spec.kev_catalog, indent=1).encode()
            add("data/kev/known_exploited_vulnerabilities.json", body, "kev", len(spec.kev_catalog["vulnerabilities"]),
                "application/json")
            providers["kev"] = {
                "required": True, "source": "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                "schema": "cisa-kev", "schema_version": "1", "coverage": "snapshot", "from_state": None,
                "to_state": {"catalog_version": spec.kev_catalog["catalogVersion"],
                             "date_released": spec.kev_catalog["dateReleased"]},
                "dataset_version": spec.kev_catalog["catalogVersion"],
                "record_counts": {"total": len(spec.kev_catalog["vulnerabilities"])},
            }
        if spec.epss_csv is not None:
            first = spec.epss_csv.splitlines()[0]
            meta = dict(part.split(":", 1) for part in first.lstrip("#").split(","))
            rows = sum(1 for ln in spec.epss_csv.splitlines()[2:] if ln.strip())
            add("data/epss/epss_scores.csv", spec.epss_csv.encode(), "epss", rows, "text/csv")
            score_date = meta["score_date"][:10]
            providers["epss"] = {
                "required": True, "source": "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz",
                "schema": "first-epss-csv", "schema_version": "1", "coverage": "snapshot", "from_state": None,
                "to_state": {"score_date": score_date, "model_version": meta.get("model_version", "")},
                "dataset_version": score_date, "record_counts": {"total": rows},
            }

        baseline_id = spec.baseline_id or spec.bundle_id
        manifest = {
            "contract": "pg-vuln-bundle", "contract_version": "1.0", "bundle_id": spec.bundle_id,
            "bundle_type": spec.bundle_type,
            "recovery": {"is_recovery": bool(spec.recovery_reason), "reason": spec.recovery_reason,
                         "covers_sequences": spec.covers_sequences},
            "sequence": spec.sequence, "previous_sequence": spec.previous_sequence,
            "baseline": {"baseline_id": baseline_id, "baseline_sequence": spec.baseline_sequence or spec.sequence},
            "segment": {"index": 1, "count": 1, "set_id": spec.bundle_id},
            "created_at": _iso(spec.created_at),
            "producer": {"id": spec.producer_id, "name": "pgvm-test-packer", "version": "1.0.0"},
            "providers": providers, "files": files,
        }
        if edit_manifest:
            edit_manifest(manifest)
        manifest_bytes = json.dumps(manifest, indent=2).encode()
        (stage / "manifest.json").write_bytes(manifest_bytes)
        signature = key.sign(manifest_bytes)
        (stage / "manifest.sig").write_text(json.dumps({
            "algorithm": "Ed25519", "key_id": key_id, "signed_file": "manifest.json",
            "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
            "signature": base64.b64encode(signature).decode()}))
        lines = [f"{hashlib.sha256(manifest_bytes).hexdigest()}  manifest.json"]
        lines += [f"{f['sha256']}  {f['path']}" for f in files]
        (stage / "checksums.sha256").write_text("\n".join(lines) + "\n")
        if tamper:
            tamper(stage)
        name = file_name or (f"vulnbundle-{spec.created_at.astimezone(timezone.utc):%Y%m%d}-{spec.sequence:06d}-"
                f"{spec.bundle_type}-c1.7z")
        archive = out_dir / name
        if archive.exists():
            archive.unlink()
        members = sorted(p.relative_to(stage).as_posix() for p in stage.rglob("*") if p.is_file())
        tool.create(archive, stage, members)
        return archive
