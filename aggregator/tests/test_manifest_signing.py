"""Manifest building + schema validation, file naming, checksum format, Ed25519 round trip."""
import base64
import copy
import json
import uuid
from datetime import datetime, timezone

import pytest

from aggregator.manifest import (FILE_NAME_RE, ManifestError, build_manifest, bundle_file_name, checksums_text,
                                 manifest_bytes, parse_checksums, utc_iso, validate_manifest)
from aggregator.signing import SigningError, fingerprint, keygen, load_private_key, sign_manifest, verify_manifest

H = "a" * 64


def sample(bundle_type="delta", **kw):
    bid = str(uuid.uuid4())
    providers = {
        "nvd": {"required": True, "source": "https://services.nvd.nist.gov/rest/json/cves/2.0", "schema": "nvd-cve-api",
                "schema_version": "2.0", "coverage": "incremental",
                "from_state": None if bundle_type == "baseline" else {"last_modified": "2026-10-07T06:00:00Z"},
                "to_state": {"last_modified": "2026-10-08T06:00:00Z"}, "dataset_version": "2026-10-08T06:00:00Z",
                "record_counts": {"total": 3, "new": 1, "modified": 2, "rejected": 0}},
        "kev": {"required": True, "source": "x", "schema": "cisa-kev", "schema_version": "1", "coverage": "snapshot",
                "from_state": None, "to_state": {"catalog_version": "2026.10.04", "date_released": "2026-10-04T18:52:56.0635Z"},
                "dataset_version": "2026.10.04", "record_counts": {"total": 2}},
    }
    files = [{"path": "data/nvd/cve-000001.ndjson", "provider": "nvd", "sha256": H, "size": 10, "records": 3,
              "media_type": "application/x-ndjson"},
             {"path": "data/kev/known_exploited_vulnerabilities.json", "provider": "kev", "sha256": H, "size": 5,
              "records": 2, "media_type": "application/json"}]
    args = dict(bundle_id=bid, bundle_type=bundle_type, sequence=2, previous_sequence=1,
                baseline_id=bid if bundle_type == "baseline" else str(uuid.uuid4()), baseline_sequence=1,
                created_at=datetime(2026, 10, 8, 6, 0, 12, 345678, tzinfo=timezone.utc), producer_id="aggregator-01",
                providers=providers, files=files)
    args.update(kw)
    return build_manifest(**args)


def test_manifest_matches_contract_schema():
    m = sample()
    validate_manifest(m)
    assert m["created_at"] == "2026-10-08T06:00:12Z"
    assert m["segment"] == {"index": 1, "count": 1, "set_id": m["bundle_id"]}
    assert m["recovery"] == {"is_recovery": False, "reason": None, "covers_sequences": []}
    assert m["contract"] == "pg-vuln-bundle" and m["contract_version"] == "1.0"
    assert m["producer"]["name"] == "aegis-aggregator"


def test_baseline_names_itself():
    m = sample("baseline", previous_sequence=None, sequence=1)
    validate_manifest(m)
    bad = copy.deepcopy(m)
    bad["baseline"]["baseline_id"] = str(uuid.uuid4())
    with pytest.raises(ManifestError, match="name itself"):
        validate_manifest(bad)


@pytest.mark.parametrize("breaker, message", [
    (lambda m: m.update(sequence=0), "sequence"),
    (lambda m: m.update(bundle_type="full"), "bundle_type"),
    (lambda m: m["files"][0].update(sha256="XYZ"), "sha256"),
    (lambda m: m["files"][0].update(path="data/nvd/../x"), "path"),
    (lambda m: m["files"][0].update(path="data/NVD/x.ndjson"), "path"),
    (lambda m: m["providers"]["nvd"]["record_counts"].update(total=4), "record_counts"),
    (lambda m: m["providers"]["kev"].update(from_state={"x": 1}), "from_state"),
    (lambda m: m.update(contract_version="2.0"), "contract_version"),
    (lambda m: m["producer"].update(id="bad id!"), "producer"),
    (lambda m: m["files"].append(dict(m["files"][0])), "more than once"),
])
def test_manifest_rejects_contract_violations(breaker, message):
    m = sample()
    breaker(m)
    with pytest.raises(ManifestError, match=message):
        validate_manifest(m)


def test_file_name():
    name = bundle_file_name(datetime(2026, 10, 8, 23, 59, tzinfo=timezone.utc), 1, "baseline")
    assert name == "vulnbundle-20261008-000001-baseline-c1.7z"
    assert bundle_file_name(datetime(2026, 10, 9, tzinfo=timezone.utc), 107, "delta") == "vulnbundle-20261009-000107-delta-c1.7z"
    assert FILE_NAME_RE.match(name) and FILE_NAME_RE.match("vulnbundle-20270101-000180-baseline-c1-part02of03.7z")


def test_utc_iso_formats():
    assert utc_iso(datetime(2026, 10, 8, 6, tzinfo=timezone.utc)) == "2026-10-08T06:00:00Z"
    assert utc_iso(datetime(2026, 10, 8, 6, 0, 0, 903000, tzinfo=timezone.utc)) == "2026-10-08T06:00:00.903Z"


def test_checksums_sha256sum_format():
    text = checksums_text([("manifest.json", H), ("data/nvd/cve-000001.ndjson", "b" * 64)])
    assert text == f"{H}  manifest.json\n{'b' * 64}  data/nvd/cve-000001.ndjson\n"
    assert parse_checksums(text) == {"manifest.json": H, "data/nvd/cve-000001.ndjson": "b" * 64}
    with pytest.raises(ManifestError):
        parse_checksums("deadbeef manifest.json")


def test_manifest_bytes_are_utf8_json():
    m = sample()
    b = manifest_bytes(m)
    assert json.loads(b.decode("utf-8")) == m and b.endswith(b"\n")


# ---- signing ------------------------------------------------------------------------------------
def test_sign_verify_round_trip_and_tamper_detection():
    seed, entry = keygen("agg-2026-01")
    key = load_private_key(seed)
    mbytes = manifest_bytes(sample())
    sig = sign_manifest(mbytes, key, "agg-2026-01")
    parsed = json.loads(sig)
    assert set(parsed) == {"algorithm", "key_id", "signed_file", "manifest_sha256", "signature"}
    assert parsed["algorithm"] == "Ed25519" and parsed["signed_file"] == "manifest.json"
    assert len(base64.b64decode(parsed["signature"])) == 64
    assert verify_manifest(mbytes, sig, entry["public_key"])["key_id"] == "agg-2026-01"

    tampered = mbytes.replace(b'"sequence": 2', b'"sequence": 3')
    with pytest.raises(SigningError):
        verify_manifest(tampered, sig, entry["public_key"])
    # Same JSON, different bytes (re-serialised): the signature is over exact bytes.
    reserialised = json.dumps(json.loads(mbytes)).encode()
    with pytest.raises(SigningError):
        verify_manifest(reserialised, sig, entry["public_key"])
    _, other = keygen("other")
    with pytest.raises(SigningError, match="verification failed"):
        verify_manifest(mbytes, sig, other["public_key"])
    forged = dict(parsed, manifest_sha256=H)
    with pytest.raises(SigningError, match="manifest_sha256"):
        verify_manifest(mbytes, json.dumps(forged).encode(), entry["public_key"])


def test_keygen_trust_store_entry_format():
    seed, entry = keygen("agg-2026-01", comment="primary", demo=True)
    assert len(base64.b64decode(seed)) == 32
    assert set(entry) == {"key_id", "algorithm", "public_key", "status", "not_before", "not_after", "demo", "comment"}
    assert entry["algorithm"] == "Ed25519" and entry["status"] == "active" and entry["not_after"] is None
    assert entry["demo"] is True and len(base64.b64decode(entry["public_key"])) == 32
    assert entry["not_before"].endswith("T00:00:00Z")
    assert len(fingerprint(entry["public_key"])) == 64


@pytest.mark.parametrize("value, message", [("", "not set"), ("!!!", "base64"), (base64.b64encode(b"x" * 31).decode(), "32 bytes")])
def test_private_key_errors(value, message):
    with pytest.raises(SigningError, match=message):
        load_private_key(value)
