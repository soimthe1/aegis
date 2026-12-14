"""CISA Known Exploited Vulnerabilities catalog (snapshot)."""
from __future__ import annotations

import json
import re
from pathlib import Path

from .base import ProviderValidationError, SnapshotProvider

CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,}$")


def validate_kev(data: object) -> dict:
    if not isinstance(data, dict):
        raise ProviderValidationError("kev: top level must be an object")
    for key in ("title", "catalogVersion", "dateReleased"):
        if not isinstance(data.get(key), str) or not data[key]:
            raise ProviderValidationError(f"kev: missing or empty {key}")
    vulns = data.get("vulnerabilities")
    if not isinstance(vulns, list):
        raise ProviderValidationError("kev: vulnerabilities must be a list")
    if not isinstance(data.get("count"), int) or data["count"] != len(vulns):
        raise ProviderValidationError(f"kev: count {data.get('count')!r} != {len(vulns)} vulnerabilities")
    for i, v in enumerate(vulns):
        if not isinstance(v, dict) or not isinstance(v.get("cveID"), str) or not CVE_RE.match(v["cveID"]):
            raise ProviderValidationError(f"kev: vulnerabilities[{i}] has no valid cveID")
    return {
        "dataset_version": data["catalogVersion"],
        "to_state": {"catalog_version": data["catalogVersion"], "date_released": data["dateReleased"]},
        "records": len(vulns),
    }


class KevProvider(SnapshotProvider):
    name = "kev"
    schema = "cisa-kev"
    schema_version = "1"
    bundle_file = "known_exploited_vulnerabilities.json"
    media_type = "application/json"

    def validate_file(self, path: Path) -> dict:
        try:
            data = json.loads(path.read_bytes().decode("utf-8-sig"))
        except ValueError as exc:
            raise ProviderValidationError(f"kev: not valid JSON ({exc})") from None
        return validate_kev(data)
