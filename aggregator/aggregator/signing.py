"""Ed25519 manifest signing (contract section 6). The private seed comes only from the environment."""
from __future__ import annotations

import base64
import binascii
import hashlib
import json
from datetime import datetime, timezone

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, NoEncryption, PrivateFormat, PublicFormat


class SigningError(RuntimeError):
    pass


def load_private_key(seed_b64: str) -> Ed25519PrivateKey:
    if not seed_b64:
        raise SigningError("signing key not set (BUNDLE_SIGNING_KEY is empty)")
    try:
        seed = base64.b64decode(seed_b64, validate=True)
    except (binascii.Error, ValueError):
        raise SigningError("BUNDLE_SIGNING_KEY is not valid base64") from None
    if len(seed) != 32:
        raise SigningError(f"BUNDLE_SIGNING_KEY must decode to 32 bytes, got {len(seed)}")
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key_b64(key: Ed25519PrivateKey) -> str:
    raw = key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)
    return base64.b64encode(raw).decode()


def fingerprint(public_b64: str) -> str:
    """SHA-256 of the raw 32-byte public key, hex. Shown in the UI so operators can compare keys."""
    return hashlib.sha256(base64.b64decode(public_b64)).hexdigest()


def sign_manifest(manifest_bytes: bytes, key: Ed25519PrivateKey, key_id: str) -> bytes:
    """manifest.sig content: signature over the exact manifest bytes (no re-serialisation)."""
    sig = {
        "algorithm": "Ed25519",
        "key_id": key_id,
        "signed_file": "manifest.json",
        "manifest_sha256": hashlib.sha256(manifest_bytes).hexdigest(),
        "signature": base64.b64encode(key.sign(manifest_bytes)).decode(),
    }
    return (json.dumps(sig, indent=2) + "\n").encode()


def verify_manifest(manifest_bytes: bytes, sig_bytes: bytes, public_b64: str) -> dict:
    """Raise SigningError unless manifest.sig is a valid Ed25519 signature over manifest_bytes."""
    try:
        sig = json.loads(sig_bytes)
        pub = Ed25519PublicKey.from_public_bytes(base64.b64decode(public_b64, validate=True))
        signature = base64.b64decode(sig["signature"], validate=True)
    except (ValueError, KeyError, TypeError, binascii.Error) as exc:
        raise SigningError(f"malformed manifest.sig or public key: {exc}") from None
    if sig.get("algorithm") != "Ed25519" or sig.get("signed_file") != "manifest.json":
        raise SigningError("manifest.sig: unsupported algorithm or signed_file")
    if sig.get("manifest_sha256") != hashlib.sha256(manifest_bytes).hexdigest():
        raise SigningError("manifest.sig: manifest_sha256 does not match manifest.json")
    try:
        pub.verify(signature, manifest_bytes)
    except InvalidSignature:
        raise SigningError("signature verification failed") from None
    return sig


def keygen(key_id: str, comment: str = "", demo: bool = False) -> tuple[str, dict]:
    """New key: (base64 seed for BUNDLE_SIGNING_KEY, consumer trust-store entry)."""
    key = Ed25519PrivateKey.generate()
    seed = key.private_bytes(Encoding.Raw, PrivateFormat.Raw, NoEncryption())
    entry = {
        "key_id": key_id,
        "algorithm": "Ed25519",
        "public_key": public_key_b64(key),
        "status": "active",
        "not_before": datetime.now(timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0)
        .strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": None,
        "demo": demo,
        "comment": comment,
    }
    return base64.b64encode(seed).decode(), entry
