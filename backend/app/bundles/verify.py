"""
Verification of an untrusted bundle archive, in the order of contract section 7. Nothing in
this module touches the database: it either returns a fully verified extraction or raises
BundleRejected.
"""
from __future__ import annotations

import hashlib
import shutil
from collections.abc import Callable
from dataclasses import dataclass, field
from pathlib import Path

from app.bundles.archive import FIXED_NAMES, Limits, SevenZip, check_extracted, check_listing, find_tool
from app.bundles.errors import BundleRejected
from app.bundles.manifest import ManifestCheck, check_filename, validate_manifest
from app.bundles.trust import SignatureCheck, check_key_validity, load_trust_store, verify_signature
from app.config import settings

CHUNK = 1024 * 1024


def sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for block in iter(lambda: fh.read(CHUNK), b""):
            h.update(block)
    return h.hexdigest()


def limits_from_settings() -> Limits:
    b = settings.bundles
    mb = 1024 * 1024
    return Limits(max_archive_bytes=b.max_archive_mb * mb, max_uncompressed_bytes=b.max_uncompressed_mb * mb,
                  max_file_bytes=b.max_file_mb * mb, max_entries=b.max_entries, max_ratio=b.max_ratio,
                  timeout_seconds=b.tool_timeout_seconds)


def seven_zip() -> SevenZip:
    b = settings.bundles
    return SevenZip(find_tool(b.seven_zip, settings.project_root), limits_from_settings(),
                    settings.secret(b.archive_password_env))


@dataclass
class VerifiedBundle:
    archive_sha256: str
    archive_size: int
    manifest_check: ManifestCheck
    signature: SignatureCheck
    extract_dir: Path
    warnings: list[str] = field(default_factory=list)

    @property
    def manifest(self) -> dict:
        return self.manifest_check.manifest

    def data_path(self, rel: str) -> Path:
        return self.extract_dir / rel


Progress = Callable[[str, dict], None]


def _noop(stage: str, detail: dict) -> None:
    return None


def verify_archive(archive: Path, work_dir: Path, file_name: str, *, tool: SevenZip | None = None,
                   trust_store: Path | None = None,
                   progress: Progress = _noop) -> VerifiedBundle:
    """Steps 1-6 of contract section 7. `work_dir` must be a fresh, empty directory."""
    tool = tool or seven_zip()
    limits = tool.limits

    # 1. size, digest
    size = archive.stat().st_size
    if size > limits.max_archive_bytes:
        raise BundleRejected("BUNDLE_TOO_LARGE", f"archive is {size} bytes (limit {limits.max_archive_bytes})")
    digest = sha256_file(archive)
    progress("received", {"archive_sha256": digest, "archive_size": size})

    # 2. list without extracting
    listing = tool.list(archive)
    check_listing(listing, limits, password_configured=bool(tool.password))
    archive_files = {e.path for e in listing.files}

    # 3. signature over manifest bytes
    meta_dir = work_dir / "meta"
    tool.extract(archive, meta_dir, ["manifest.json", "manifest.sig"])
    manifest_bytes = (meta_dir / "manifest.json").read_bytes()
    sig_bytes = (meta_dir / "manifest.sig").read_bytes()
    keys = load_trust_store(trust_store or settings.path(settings.bundles.trust_store))
    signature = verify_signature(manifest_bytes, sig_bytes, keys)

    # 4. manifest content (authenticated from here on)
    check = validate_manifest(manifest_bytes)
    check_key_validity(keys[signature.key_id], check.created_at)
    warnings = list(check.warnings) + check_filename(file_name, check.manifest)
    progress("verified", {"key_id": signature.key_id, "bundle_id": check.manifest["bundle_id"],
                          "sequence": check.manifest["sequence"], "bundle_type": check.manifest["bundle_type"]})

    # 5. listed data files == manifest files
    declared = {f["path"] for f in check.manifest["files"]}
    actual_data = {p for p in archive_files if p not in FIXED_NAMES}
    if declared != actual_data:
        raise BundleRejected("FILE_LIST_MISMATCH", "archive data files differ from the signed manifest",
                             missing=sorted(declared - actual_data)[:20], unexpected=sorted(actual_data - declared)[:20])

    # 6. extract everything into a fresh directory, re-check, hash
    extract_dir = work_dir / "x"
    tool.extract(archive, extract_dir)
    check_extracted(extract_dir, archive_files)
    checked = 0
    for f in check.manifest["files"]:
        path = extract_dir / f["path"]
        actual_size = path.stat().st_size
        if actual_size != f["size"]:
            raise BundleRejected("SIZE_MISMATCH", f"{f['path']}: {actual_size} bytes, manifest says {f['size']}",
                                 file=f["path"])
        if sha256_file(path) != f["sha256"]:
            raise BundleRejected("CHECKSUM_MISMATCH", f"{f['path']}: SHA-256 differs from the signed manifest",
                                 file=f["path"])
        checked += 1
    if (extract_dir / "manifest.json").read_bytes() != manifest_bytes:
        raise BundleRejected("SIGNATURE_INVALID", "manifest.json changed between the two extractions")
    warnings += _checksums_file_warnings(extract_dir, check.manifest, manifest_bytes)
    shutil.rmtree(meta_dir, ignore_errors=True)
    progress("extracted", {"files_verified": checked})
    return VerifiedBundle(digest, size, check, signature, extract_dir, warnings)


def _checksums_file_warnings(root: Path, manifest: dict, manifest_bytes: bytes) -> list[str]:
    """checksums.sha256 is an operator aid; it must agree with the signed manifest when present."""
    path = root / "checksums.sha256"
    if not path.exists():
        return ["checksums.sha256 is missing (operator aid only; the signed manifest was verified)"]
    expected = {f["path"]: f["sha256"] for f in manifest["files"]}
    expected["manifest.json"] = hashlib.sha256(manifest_bytes).hexdigest()
    listed: dict[str, str] = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            digest, _, name = line.partition(" ")
            listed[name.lstrip(" *")] = digest.lower()
    if listed != expected:
        raise BundleRejected("CHECKSUM_MISMATCH", "checksums.sha256 disagrees with the signed manifest")
    return []
