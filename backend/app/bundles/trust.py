"""
Bundle signing trust store and Ed25519 verification (contract section 6).

The trust store is a JSON file of *public* keys managed by administrators (path:
bundles.trust_store). It is re-read on every verification, so an edited file (rotation,
revocation) takes effect without restarting the worker. Entries flagged `"demo": true` (keys of the
former demo mode) make the whole trust store invalid: only real aggregator keys belong in it.
"""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from app.bundles.errors import BundleImportFailed, BundleRejected

STATUSES = ("active", "retired", "revoked")


@dataclass(frozen=True)
class TrustedKey:
    key_id: str
    public_key: bytes
    status: str
    not_before: datetime | None
    not_after: datetime | None
    revoked_at: datetime | None
    comment: str

    @property
    def fingerprint(self) -> str:
        return hashlib.sha256(self.public_key).hexdigest()[:32]


def _ts(value) -> datetime | None:
    if not value:
        return None
    return datetime.fromisoformat(str(value).replace("Z", "+00:00"))


def load_trust_store(path: Path) -> dict[str, TrustedKey]:
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise BundleImportFailed("TRUST_STORE_MISSING", f"trust store {path} not found") from exc
    except (OSError, ValueError) as exc:
        raise BundleImportFailed("TRUST_STORE_INVALID", f"trust store {path} is not valid JSON: {exc}") from exc
    keys: dict[str, TrustedKey] = {}
    for i, raw in enumerate(data.get("keys") or []):
        try:
            key_id = str(raw["key_id"])
            if raw.get("algorithm", "Ed25519") != "Ed25519":
                raise ValueError("only Ed25519 keys are supported")
            public = base64.b64decode(raw["public_key"], validate=True)
            if len(public) != 32:
                raise ValueError("public_key must be 32 bytes (base64)")
            status = raw.get("status", "active")
            if status not in STATUSES:
                raise ValueError(f"status must be one of {STATUSES}")
            if key_id in keys:
                raise ValueError("duplicate key_id")
            if raw.get("demo"):
                raise ValueError(f"key {key_id!r} is flagged \"demo\": true; demo keys are not accepted - "
                                 "remove it and keep only the aggregator's real signing key(s)")
            keys[key_id] = TrustedKey(key_id, public, status, _ts(raw.get("not_before")), _ts(raw.get("not_after")),
                                      _ts(raw.get("revoked_at")), str(raw.get("comment", "")))
        except (KeyError, ValueError, binascii.Error) as exc:
            raise BundleImportFailed("TRUST_STORE_INVALID", f"trust store entry {i}: {exc}") from exc
    return keys


@dataclass
class SignatureCheck:
    key_id: str
    key_status: str
    fingerprint: str


def verify_signature(manifest_bytes: bytes, sig_bytes: bytes, keys: dict[str, TrustedKey]) -> SignatureCheck:
    """Cryptographic check only (who signed these exact bytes). Validity window is checked by
    `check_key_validity` once the manifest - now authenticated - tells us when it was created."""
    try:
        sig = json.loads(sig_bytes.decode("utf-8"))
        algorithm, key_id = sig["algorithm"], str(sig["key_id"])
        signature = base64.b64decode(sig["signature"], validate=True)
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        raise BundleRejected("SIGNATURE_INVALID", f"manifest.sig is malformed: {exc}") from exc
    if algorithm != "Ed25519":
        raise BundleRejected("SIGNATURE_INVALID", f"unsupported signature algorithm {algorithm!r}")
    if sig.get("signed_file", "manifest.json") != "manifest.json":
        raise BundleRejected("SIGNATURE_INVALID", "manifest.sig does not sign manifest.json")
    digest = hashlib.sha256(manifest_bytes).hexdigest()
    if sig.get("manifest_sha256") and sig["manifest_sha256"].lower() != digest:
        raise BundleRejected("SIGNATURE_INVALID", "manifest.json SHA-256 differs from the value in manifest.sig")
    key = keys.get(key_id)
    if key is None:
        raise BundleRejected("KEY_UNKNOWN", f"signing key {key_id!r} is not in the trust store", key_id=key_id)
    if key.status == "revoked":
        raise BundleRejected("KEY_REVOKED", f"signing key {key_id!r} is revoked", key_id=key_id)
    try:
        Ed25519PublicKey.from_public_bytes(key.public_key).verify(signature, manifest_bytes)
    except InvalidSignature as exc:
        raise BundleRejected("SIGNATURE_INVALID", f"Ed25519 signature does not verify with key {key_id!r}",
                             key_id=key_id) from exc
    return SignatureCheck(key_id, key.status, key.fingerprint)


def check_key_validity(key: TrustedKey, created_at: datetime) -> None:
    if key.not_before and created_at < key.not_before:
        raise BundleRejected("KEY_NOT_VALID", f"bundle created {created_at.isoformat()} before key {key.key_id!r} "
                             f"became valid ({key.not_before.isoformat()})", key_id=key.key_id)
    if key.not_after and created_at > key.not_after:
        raise BundleRejected("KEY_NOT_VALID", f"bundle created {created_at.isoformat()} after key {key.key_id!r} "
                             f"expired ({key.not_after.isoformat()})", key_id=key.key_id)
