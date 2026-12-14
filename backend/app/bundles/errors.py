"""Operator-facing bundle errors. Every rejection carries a stable code and an actionable message;
nothing secret (keys, passwords) ever goes into either."""
from __future__ import annotations


class BundleRejected(Exception):
    """The bundle is untrusted or malformed. Nothing from it may reach the knowledge base."""

    def __init__(self, code: str, message: str, **detail):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


class BundleImportFailed(Exception):
    """A trusted bundle could not be processed (environment problem, bug). Safe to retry."""

    def __init__(self, code: str, message: str, **detail):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail


# code -> what the operator should do (shown next to the error in the UI)
HINTS = {
    "BUNDLE_TOO_LARGE": "Raise bundles.max_archive_mb if the bundle is genuine, or ask for a segmented baseline.",
    "ARCHIVE_UNREADABLE": "The file is not a readable .7z archive. Re-transfer it from the dispatch directory.",
    "ARCHIVE_ENCRYPTED": "The archive is encrypted. Set bundles.archive_password_env and the secret, or ask for an unencrypted bundle.",
    "ARCHIVE_PASSWORD_WRONG": "The configured archive password does not open this bundle.",
    "UNSAFE_ENTRY": "The archive contains a path or file type the contract forbids. Treat the file as suspicious.",
    "TOO_MANY_ENTRIES": "The archive has more entries than bundles.max_entries allows.",
    "DECOMPRESSION_LIMIT": "Uncompressed size or compression ratio exceeds the configured limits (possible decompression bomb).",
    "MANIFEST_MISSING": "manifest.json or manifest.sig is missing; this is not a contract bundle.",
    "SIGNATURE_INVALID": "Signature verification failed. The bundle was altered or signed by another key. Do not import; re-transfer.",
    "KEY_UNKNOWN": "The signing key is not in the trust store. Add the producer's public key (Administration > Bundle keys) if it is legitimate.",
    "KEY_REVOKED": "The signing key is revoked. Bundles signed by it are refused. Ask for a bundle signed with a current key.",
    "KEY_NOT_VALID": "The bundle's creation time is outside the signing key's validity window.",
    "MANIFEST_INVALID": "The manifest does not match the bundle contract schema.",
    "CONTRACT_UNSUPPORTED": "Bundle contract version unsupported. Upgrade this application or ask for a bundle in a supported version.",
    "FILENAME_MISMATCH": "The file name disagrees with the signed manifest (sequence or type). Re-transfer the original file.",
    "FILE_LIST_MISMATCH": "The archive's files differ from the signed manifest's file list.",
    "CHECKSUM_MISMATCH": "A data file's SHA-256 differs from the signed manifest: the file is corrupted or tampered.",
    "SIZE_MISMATCH": "A data file's size differs from the signed manifest.",
    "SEQUENCE_CONFLICT": "Another bundle with this producer and sequence was already imported. The producer reused a sequence.",
    "PROVIDER_UNSUPPORTED": "The bundle requires a provider this version cannot import.",
    "RECORD_INVALID": "A provider record is malformed. The producer should not have packaged it; report to the feed operators.",
    "COUNT_MISMATCH": "Record counts differ from the manifest.",
    "SEVEN_ZIP_MISSING": "7-Zip is not installed or bundles.seven_zip points to a missing file.",
    "TOOL_TIMEOUT": "7-Zip did not finish within bundles.tool_timeout_seconds.",
}
