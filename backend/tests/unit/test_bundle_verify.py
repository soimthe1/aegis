"""Bundle verification against real 7-Zip archives: every rejection path of contract section 7."""
import json
from pathlib import Path

import pytest

from app.bundles.archive import Entry, Limits, Listing, check_listing
from app.bundles.errors import BundleImportFailed, BundleRejected
from app.bundles.packer import BundleSpec, build_bundle
from app.bundles.verify import verify_archive
from tests.helpers import KeyPair, epss_csv, kev_catalog, kev_entry, nvd_record, tool, ts, write_trust_store

SIGNER = KeyPair("test-2026-01")


def _spec(**kw) -> BundleSpec:
    base = dict(sequence=1, bundle_type="baseline", created_at=ts("2026-10-08T06:00:00"),
                nvd_records=[nvd_record("CVE-2021-44228"), nvd_record("CVE-2024-3094")],
                nvd_to=ts("2026-10-08T06:00:00"),
                kev_catalog=kev_catalog("2026.10.04", [kev_entry("CVE-2021-44228")]),
                epss_csv=epss_csv("2026-10-07", {"CVE-2021-44228": (0.94358, 0.99961)}))
    base.update(kw)
    return BundleSpec(**base)


def _build(tmp_path: Path, signer: KeyPair = SIGNER, **kw) -> Path:
    hooks = {k: kw.pop(k) for k in ("tamper", "edit_manifest", "file_name") if k in kw}
    return build_bundle(_spec(**kw), tmp_path / "out", seed_b64=signer.seed, key_id=signer.key_id, tool=tool(),
                        **hooks)


def _verify(tmp_path: Path, archive: Path, *keys: KeyPair, file_name=None, sz=None):
    store = write_trust_store(tmp_path / "trust.json", *(keys or (SIGNER,)))
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    return verify_archive(archive, work, file_name or archive.name, tool=sz or tool(), trust_store=store)


def _rejected(code, fn, *args, **kwargs):
    with pytest.raises(BundleRejected) as info:
        fn(*args, **kwargs)
    assert info.value.code == code, info.value.message
    return info.value


def test_valid_bundle_verifies(tmp_path):
    archive = _build(tmp_path)
    vb = _verify(tmp_path, archive)
    assert vb.manifest["sequence"] == 1
    assert vb.signature.key_id == "test-2026-01"
    assert len(vb.archive_sha256) == 64
    assert (vb.extract_dir / "data/nvd/cve-000001.ndjson").read_text().count("\n") == 2
    assert vb.warnings == []


def test_tampered_data_file_is_rejected(tmp_path):
    def tamper(stage):
        p = stage / "data/nvd/cve-000001.ndjson"
        p.write_bytes(p.read_bytes().replace(b"Apache", b"Apachf"))       # same size, different bytes
    _rejected("CHECKSUM_MISMATCH", _verify, tmp_path, _build(tmp_path, tamper=tamper))


def test_tampered_manifest_breaks_signature(tmp_path):
    def tamper(stage):
        p = stage / "manifest.json"
        p.write_bytes(p.read_bytes().replace(b'"sequence": 1', b'"sequence": 2'))
    _rejected("SIGNATURE_INVALID", _verify, tmp_path, _build(tmp_path, tamper=tamper))


def test_unknown_key(tmp_path):
    other = KeyPair("someone-else")
    _rejected("KEY_UNKNOWN", _verify, tmp_path, _build(tmp_path, signer=other), SIGNER)


def test_wrong_key_material_same_id(tmp_path):
    impostor = KeyPair("test-2026-01")          # same id, different private key
    _rejected("SIGNATURE_INVALID", _verify, tmp_path, _build(tmp_path, signer=impostor), SIGNER)


def test_revoked_key(tmp_path):
    revoked = KeyPair("old-key", status="revoked", revoked_at="2026-03-01T00:00:00Z")
    _rejected("KEY_REVOKED", _verify, tmp_path, _build(tmp_path, signer=revoked), revoked)


def test_retired_key_window(tmp_path):
    retired = KeyPair("ret", status="retired", not_before="2025-01-01T00:00:00Z", not_after="2026-06-01T00:00:00Z")
    archive = _build(tmp_path, signer=retired)                       # created 2026-10-08 > not_after
    _rejected("KEY_NOT_VALID", _verify, tmp_path, archive, retired)
    (tmp_path / "w2").mkdir()
    archive = _build(tmp_path / "w2", signer=retired, created_at=ts("2026-05-01T00:00:00"))
    assert _verify(tmp_path / "w2", archive, retired).signature.key_status == "retired"   # inside its window


def test_trust_store_with_demo_key_refused(tmp_path):
    demo = KeyPair("old-demo", demo=True)
    archive = _build(tmp_path, signer=demo)
    with pytest.raises(BundleImportFailed) as info:
        _verify(tmp_path, archive, demo, SIGNER)
    assert info.value.code == "TRUST_STORE_INVALID" and "old-demo" in info.value.message
    (tmp_path / "w2").mkdir()                                        # an explicit "demo": false is harmless
    good = _build(tmp_path / "w2")
    assert _verify(tmp_path / "w2", good, KeyPair("other", demo=False), SIGNER).signature.key_id == SIGNER.key_id


def test_unsupported_contract_major(tmp_path):
    def edit(m):
        m["contract_version"] = "2.0"
    _rejected("CONTRACT_UNSUPPORTED", _verify, tmp_path, _build(tmp_path, edit_manifest=edit))


def test_schema_violation(tmp_path):
    def edit(m):
        m["bundle_type"] = "full"
    _rejected("MANIFEST_INVALID", _verify, tmp_path, _build(tmp_path, edit_manifest=edit))


def test_record_count_mismatch(tmp_path):
    def edit(m):
        m["providers"]["nvd"]["record_counts"]["total"] = 3
    _rejected("COUNT_MISMATCH", _verify, tmp_path, _build(tmp_path, edit_manifest=edit))


def test_required_unknown_provider(tmp_path):
    def edit(m):
        m["providers"]["osv"] = dict(m["providers"]["kev"], required=True)
    _rejected("PROVIDER_UNSUPPORTED", _verify, tmp_path, _build(tmp_path, edit_manifest=edit))


def test_optional_unknown_provider_is_skipped(tmp_path):
    def edit(m):
        m["providers"]["osv"] = dict(m["providers"]["kev"], required=False, record_counts={"total": 0})
    vb = _verify(tmp_path, _build(tmp_path, edit_manifest=edit))
    assert vb.manifest_check.skipped_providers == ["osv"]


def test_extra_file_not_in_manifest(tmp_path):
    def tamper(stage):
        (stage / "data/nvd/cve-000099.ndjson").write_text("{}\n")
    _rejected("FILE_LIST_MISMATCH", _verify, tmp_path, _build(tmp_path, tamper=tamper))


def test_forbidden_root_file(tmp_path):
    def tamper(stage):
        (stage / "run-me.bat").write_text("echo hi")
    _rejected("UNSAFE_ENTRY", _verify, tmp_path, _build(tmp_path, tamper=tamper))


def test_filename_disagrees_with_manifest(tmp_path):
    archive = _build(tmp_path)
    _rejected("FILENAME_MISMATCH", _verify, tmp_path, archive, file_name="vulnbundle-20261008-000007-delta-c1.7z")


def test_nonstandard_filename_is_warning(tmp_path):
    vb = _verify(tmp_path, _build(tmp_path), file_name="renamed-by-operator.7z")
    assert any("naming pattern" in w for w in vb.warnings)


def test_checksums_file_must_agree(tmp_path):
    def tamper(stage):
        (stage / "checksums.sha256").write_text("0" * 64 + "  manifest.json\n")
    _rejected("CHECKSUM_MISMATCH", _verify, tmp_path, _build(tmp_path, tamper=tamper))


def test_not_an_archive(tmp_path):
    bogus = tmp_path / "vulnbundle-20261008-000001-baseline-c1.7z"
    bogus.write_bytes(b"this is not 7z" * 100)
    _rejected("ARCHIVE_UNREADABLE", _verify, tmp_path, bogus)


def test_decompression_bomb_ratio(tmp_path):
    def tamper(stage):
        # replace EPSS with 20 MB of zeros AFTER signing: ratio check fires before hashing
        (stage / "data/epss/epss_scores.csv").write_bytes(b"0" * (20 * 1024 * 1024))
    archive = _build(tmp_path, tamper=tamper)
    _rejected("DECOMPRESSION_LIMIT", _verify, tmp_path, archive, sz=tool(max_ratio=50))


def test_archive_size_limit(tmp_path):
    _rejected("BUNDLE_TOO_LARGE", _verify, tmp_path, _build(tmp_path), sz=tool(max_archive_bytes=100))


def test_encrypted_archive_without_password(tmp_path):
    archive = _build(tmp_path)
    enc = tmp_path / "enc" / archive.name
    enc.parent.mkdir()
    src = tmp_path / "src"
    sz = tool()
    sz.extract(archive, src)
    sz.password = "secret"
    members = sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file())
    sz.create(enc, src, members)
    _rejected("ARCHIVE_ENCRYPTED", _verify, tmp_path, enc)


LIM = Limits(1 << 30, 1 << 30, 1 << 30, 100, 200, 60)


@pytest.mark.parametrize("path", ["../evil", "data/../../evil", "/etc/passwd", "C:/Windows/x", "data\\nvd\\x",
                                  "data/nvd/.hidden", "data/NVD/x.ndjson", "data/nvd/sub/x.ndjson", "manifest.json\x00"])
def test_listing_rejects_unsafe_paths(path):
    listing = Listing(1000, [Entry("manifest.json", 10, False, "A", False), Entry("manifest.sig", 10, False, "A", False),
                             Entry(path, 10, False, "A", False)])
    _rejected("UNSAFE_ENTRY", check_listing, listing, LIM, False)


def test_listing_rejects_symlink_and_device():
    for attrs in ("A_ lrwxrwxrwx", "_ crw-r--r--"):
        listing = Listing(1000, [Entry("manifest.json", 10, False, "A", False),
                                 Entry("manifest.sig", 10, False, "A", False),
                                 Entry("data/nvd/a.ndjson", 10, False, attrs, False)])
        _rejected("UNSAFE_ENTRY", check_listing, listing, LIM, False)


def test_listing_rejects_too_many_entries():
    entries = [Entry(f"data/nvd/f{i}.ndjson", 1, False, "A", False) for i in range(101)]
    _rejected("TOO_MANY_ENTRIES", check_listing, Listing(1000, entries), LIM, False)


def test_listing_requires_manifest():
    _rejected("MANIFEST_MISSING", check_listing, Listing(1000, [Entry("data/nvd/a.ndjson", 1, False, "A", False)]),
              LIM, False)
