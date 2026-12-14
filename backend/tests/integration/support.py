"""Integration helpers: sign and import bundles through the real pipeline, run SWIP syncs against
the contract mock over HTTP (in-process transport)."""
from __future__ import annotations

import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

from fastapi.testclient import TestClient
from sqlalchemy import func, select

from app.bundles import importer
from app.bundles.packer import BundleSpec, build_bundle
from app.db import session_scope
from app.jobs.registry import JobContext
from app.models import BundleImport, Exposure, SoftwareVersion, SoftwareProduct, Vulnerability
from tests.helpers import KeyPair, epss_csv, kev_catalog, tool, write_trust_store

SIGNER = KeyPair("it-2026-01")
T0 = datetime(2026, 9, 1, tzinfo=timezone.utc)


class BundleFactory:
    """Builds consecutive signed bundles like the aggregator would."""

    def __init__(self, tmp: Path, signer: KeyPair = SIGNER):
        self.tmp, self.signer, self.seq = tmp, signer, 0
        tmp.mkdir(parents=True, exist_ok=True)
        self.out = tmp / "produced"
        self.last_to = None
        self.baseline_id = None
        self.trust = write_trust_store(tmp / "trust.json", signer)

    def make(self, records: list[dict], *, bundle_type: str = "delta", kev: dict | None = None, epss: str | None = None,
             days: int | None = None, from_ts: datetime | None = None, sequence: int | None = None,
             previous: int | None = None, recovery: str | None = None, covers=(), **hooks) -> Path:
        self.seq = sequence or self.seq + 1
        created = T0 + timedelta(days=days if days is not None else self.seq)
        prev = previous if previous is not None else (self.seq - 1 if self.seq > 1 else None)
        spec = BundleSpec(sequence=self.seq, bundle_type=bundle_type, previous_sequence=prev, created_at=created,
                          nvd_records=records, nvd_from=from_ts or self.last_to or T0, nvd_to=created,
                          kev_catalog=kev or kev_catalog("2026.09.01", []),
                          epss_csv=epss or epss_csv(created.date().isoformat(), {}),
                          producer_id="aggregator-test", recovery_reason=recovery, covers_sequences=list(covers),
                          baseline_id=self.baseline_id)
        if bundle_type == "baseline":
            spec.baseline_id = spec.bundle_id
            self.baseline_id = spec.bundle_id
        self.last_to = created
        return build_bundle(spec, self.out, seed_b64=self.signer.seed, key_id=self.signer.key_id, tool=tool(), **hooks)


def import_bundle(path: Path, factory: BundleFactory, monkeypatch=None, copy: bool = True) -> BundleImport:
    """Queue + run the import job synchronously. Returns the final import row."""
    from app.config import settings
    if monkeypatch is not None:
        monkeypatch.setattr(settings.cfg.bundles, "trust_store", str(factory.trust))
    with session_scope() as s:
        imp = importer.create_import(s, path, file_name=path.name, source="cli", operator="tester", move=not copy)
        import_id, job_id = imp.id, imp.job_id
    try:
        importer.run_import(JobContext(job_id=job_id, worker_id="test", attempt=1), {"import_id": import_id})
    except Exception:
        pass                                            # rejected / failed imports are inspected by the test
    with session_scope() as s:
        return s.get(BundleImport, import_id)


def empty_store():
    from tests.inventory_fixture.main import Store
    st = Store()
    st.software, st.assets, st.installations = {}, {}, {}
    return st


def add_asset(store, asset_id: str, hostname: str, asset_type: str = "workstation", criticality=None):
    store.assets[asset_id] = {"asset_id": asset_id, "hostname": hostname, "fqdn": None, "asset_type": asset_type,
                              "os": {"name": "Microsoft Windows 11 Enterprise", "version": "10.0.22631.4317",
                                     "family": "windows"}, "ip_addresses": ["10.0.0.1"], "environment": None,
                              "business_unit": None, "criticality": criticality, "owner": None,
                              "internet_facing": None, "location": None, "last_seen": "2026-10-08T00:00:00Z",
                              "services": None}


def open_exposures(cve_id: str | None = None) -> list[tuple[str, str, str, str]]:
    """[(cve, product, version, match_status)] of open exposures."""
    with session_scope() as s:
        q = (select(Vulnerability.cve_id, SoftwareProduct.product, SoftwareVersion.version, Exposure.match_status)
             .join(Exposure, Exposure.vulnerability_id == Vulnerability.id)
             .join(SoftwareVersion, SoftwareVersion.id == Exposure.software_version_id)
             .join(SoftwareProduct, SoftwareProduct.id == SoftwareVersion.product_id)
             .where(Exposure.status == "open"))
        if cve_id:
            q = q.where(Vulnerability.cve_id == cve_id)
        return sorted(tuple(r) for r in s.execute(q).all())


def count(model) -> int:
    with session_scope() as s:
        return s.scalar(select(func.count()).select_from(model))


def dumps(obj) -> str:
    return json.dumps(obj, default=str, indent=1)
