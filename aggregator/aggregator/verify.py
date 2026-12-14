"""Self-check of a produced bundle, following the consumer's verification order (contract section 7)."""
from __future__ import annotations

import json
import re
import tempfile
from pathlib import Path

from .archive import SevenZip
from .manifest import FILE_NAME_RE, parse_checksums, sha256_file, validate_manifest
from .signing import verify_manifest

DATA_RE = re.compile(r"^data/[a-z0-9_]{1,32}/[A-Za-z0-9_-][A-Za-z0-9._-]{0,127}$")
DIR_RE = re.compile(r"^data(/[a-z0-9_]{1,32})?$")
TOP = {"manifest.json", "manifest.sig", "checksums.sha256"}


class VerifyError(RuntimeError):
    pass


def verify_bundle(path: Path, public_key_b64: str, seven: SevenZip) -> dict:
    archive_sha256 = sha256_file(path)
    # 2. list without extracting; entry rules
    entries = seven.list(path)
    data_entries = set()
    for e in entries:
        if "\\" in e.path or e.path.startswith("/") or ".." in e.path.split("/") or not e.path:
            raise VerifyError(f"illegal entry path {e.path!r}")
        if any(t.startswith("l") and len(t) == 10 for t in e.attributes.split()):  # posix "lrwxrwxrwx"
            raise VerifyError(f"{e.path}: links are not allowed")
        if e.is_dir:
            if not DIR_RE.match(e.path):
                raise VerifyError(f"unexpected directory {e.path!r}")
        elif e.path in TOP:
            continue
        elif DATA_RE.match(e.path):
            data_entries.add(e.path)
        else:
            raise VerifyError(f"entry {e.path!r} not allowed by the contract")
    names = {e.path for e in entries}
    if not TOP <= names:
        raise VerifyError(f"missing {sorted(TOP - names)}")
    with tempfile.TemporaryDirectory(prefix="verify-") as tmp:
        tmpdir = Path(tmp)
        # 3. signature over the exact manifest bytes
        seven.extract(path, tmpdir, ["manifest.json", "manifest.sig"])
        mbytes = (tmpdir / "manifest.json").read_bytes()
        sig = verify_manifest(mbytes, (tmpdir / "manifest.sig").read_bytes(), public_key_b64)
        # 4. schema + file name agreement
        manifest = json.loads(mbytes)
        validate_manifest(manifest)
        m = FILE_NAME_RE.match(path.name)
        if not m or int(m.group(2)) != manifest["sequence"] or m.group(3) != manifest["bundle_type"]:
            raise VerifyError(f"file name {path.name} disagrees with the manifest sequence/type")
        # 5. manifest file list == archive data entries
        listed = [f["path"] for f in manifest["files"]]
        if set(listed) != data_entries or len(listed) != len(data_entries):
            raise VerifyError("manifest files[] does not match the archive's data/ entries")
        # 6. extract everything; sizes and hashes
        seven.extract(path, tmpdir)
        for f in manifest["files"]:
            p = tmpdir / f["path"]
            if not p.is_file() or p.is_symlink():
                raise VerifyError(f"{f['path']}: not a regular file")
            if p.stat().st_size != f["size"] or sha256_file(p) != f["sha256"]:
                raise VerifyError(f"{f['path']}: size or SHA-256 mismatch")
        checks = parse_checksums((tmpdir / "checksums.sha256").read_text(encoding="utf-8"))
        expected = {"manifest.json": sha256_file(tmpdir / "manifest.json")} | {f["path"]: f["sha256"] for f in manifest["files"]}
        if checks != expected:
            raise VerifyError("checksums.sha256 disagrees with the manifest")
    return {"file": path.name, "archive_sha256": archive_sha256, "size": path.stat().st_size,
            "bundle_id": manifest["bundle_id"], "sequence": manifest["sequence"],
            "previous_sequence": manifest["previous_sequence"], "bundle_type": manifest["bundle_type"],
            "recovery": manifest["recovery"], "key_id": sig["key_id"],
            "providers": {n: {"from_state": p["from_state"], "to_state": p["to_state"],
                              "records": p["record_counts"]["total"]} for n, p in manifest["providers"].items()},
            "files": len(manifest["files"]), "result": "OK"}
