"""Shared test helpers: signing keys, trust stores and real NVD fixture records."""
from __future__ import annotations

import copy
import json
from datetime import datetime, timezone
from pathlib import Path

from app.bundles.archive import Limits, SevenZip, find_tool
from app.bundles.packer import generate_key
from app.config import REPO_ROOT

FIXTURES = Path(__file__).parent / "fixtures"


def tool(**limits) -> SevenZip:
    base = dict(max_archive_bytes=1 << 30, max_uncompressed_bytes=1 << 31, max_file_bytes=1 << 30,
                max_entries=1000, max_ratio=200, timeout_seconds=120)
    base.update(limits)
    return SevenZip(find_tool("auto", REPO_ROOT), Limits(**base))


class KeyPair:
    def __init__(self, key_id: str, status: str = "active", **extra):
        self.key_id = key_id
        self.seed, self.public = generate_key()
        self.entry = {"key_id": key_id, "algorithm": "Ed25519", "public_key": self.public, "status": status,
                      **extra}


def write_trust_store(path: Path, *pairs: KeyPair) -> Path:
    path.write_text(json.dumps({"keys": [p.entry for p in pairs]}))
    return path


def nvd_record(cve_id: str) -> dict:
    """A real NVD API 2.0 record from tests/fixtures/nvd (as {"cve": {...}})."""
    path = FIXTURES / "nvd" / f"{cve_id}.json"
    return copy.deepcopy(json.loads(path.read_text(encoding="utf-8"))["vulnerabilities"][0])


def misc_records() -> list[dict]:
    return copy.deepcopy(json.loads((FIXTURES / "nvd" / "misc-status.json").read_text())["vulnerabilities"])


def synthetic_cve(cve_id: str, *, vendor: str, product: str, last_modified: str, criteria_version: str = "*",
                  start_incl: str | None = None, end_excl: str | None = None, end_incl: str | None = None,
                  score: float = 9.8, status: str = "Analyzed", part: str = "a", description: str | None = None,
                  configurations: list | None = None) -> dict:
    """A minimal record in exact NVD API 2.0 shape, for scenario tests (version boundaries etc.)."""
    match = {"vulnerable": True, "criteria": f"cpe:2.3:{part}:{vendor}:{product}:{criteria_version}:*:*:*:*:*:*:*",
             "matchCriteriaId": "00000000-0000-0000-0000-000000000001"}
    for key, value in (("versionStartIncluding", start_incl), ("versionEndExcluding", end_excl),
                       ("versionEndIncluding", end_incl)):
        if value:
            match[key] = value
    severity = "CRITICAL" if score >= 9 else "HIGH" if score >= 7 else "MEDIUM" if score >= 4 else "LOW"
    cve = {
        "id": cve_id, "sourceIdentifier": "test@example.org", "published": "2026-01-01T00:00:00.000",
        "lastModified": last_modified, "vulnStatus": status, "cveTags": [],
        "descriptions": [{"lang": "en", "value": description or f"Test vulnerability in {vendor} {product}."}],
        "metrics": {"cvssMetricV31": [{"source": "nvd@nist.gov", "type": "Primary", "cvssData": {
            "version": "3.1", "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseScore": score,
            "baseSeverity": severity}, "exploitabilityScore": 3.9, "impactScore": 5.9}]},
        "weaknesses": [{"source": "nvd@nist.gov", "type": "Primary",
                        "description": [{"lang": "en", "value": "CWE-787"}]}],
        "configurations": configurations if configurations is not None else
        [{"nodes": [{"operator": "OR", "negate": False, "cpeMatch": [match]}]}],
        "references": [{"url": f"https://example.org/{cve_id}", "source": "test@example.org"}],
    }
    return {"cve": cve}


def kev_catalog(version: str, entries: list[dict]) -> dict:
    return {"title": "CISA Catalog of Known Exploited Vulnerabilities", "catalogVersion": version,
            "dateReleased": f"{version.replace('.', '-')}T12:00:00.000Z", "count": len(entries),
            "vulnerabilities": entries}


def kev_entry(cve_id: str, vendor: str = "Vendor", product: str = "Product", date_added: str = "2026-01-02") -> dict:
    return {"cveID": cve_id, "vendorProject": vendor, "product": product,
            "vulnerabilityName": f"{vendor} {product} Test Vulnerability", "dateAdded": date_added,
            "shortDescription": "Test entry.", "requiredAction": "Apply updates per vendor instructions.",
            "dueDate": "2026-01-23", "knownRansomwareCampaignUse": "Unknown", "notes": "", "cwes": ["CWE-787"]}


def epss_csv(score_date: str, rows: dict[str, tuple[float, float]], model: str = "v2026.06.15") -> str:
    lines = [f"#model_version:{model},score_date:{score_date}T12:00:00Z", "cve,epss,percentile"]
    lines += [f"{cve},{e:.5f},{p:.5f}" for cve, (e, p) in rows.items()]
    return "\n".join(lines) + "\n"


def ts(text: str) -> datetime:
    return datetime.fromisoformat(text).replace(tzinfo=timezone.utc)
