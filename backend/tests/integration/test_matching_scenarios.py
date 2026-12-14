"""
The critical end-to-end scenarios: signed bundles through the real pipeline, inventory through the
in-memory inventory source, deterministic two-way matching.
"""
import pytest
from sqlalchemy import select, text

from app.db import session_scope
from app.bootstrap import ensure_builtin
from app.matching.jobs import run_reconciliation
from app.models import ApplicabilityReview, Exposure, ExposureEvent, ReconciliationRun, SoftwareObservation
from app.inventory.sync import run_sync
from tests.helpers import kev_catalog, kev_entry, synthetic_cve
from tests.integration.support import BundleFactory, add_asset, empty_store, import_bundle, open_exposures

pytestmark = pytest.mark.usefixtures("db")

CHROME = ("Google Chrome", "Google LLC")


def chrome(version):
    from tests.inventory_fixture import dataset
    return dataset.W("Google Chrome", version, "Google LLC")


def chrome_cve(cve_id, *, end_excl, modified, score=8.8, **kw):
    return synthetic_cve(cve_id, vendor="google", product="chrome", end_excl=end_excl, score=score,
                         last_modified=modified, **kw)


@pytest.fixture()
def world(tmp_path, monkeypatch):
    with session_scope() as s:
        ensure_builtin(s)
    store = empty_store()
    factory = BundleFactory(tmp_path)

    class W:
        pass
    w = W()
    w.store, w.factory = store, factory
    w.sync = lambda mode="full": run_sync(store)   # every sync is a full snapshot
    w.bundle = lambda records, **kw: import_bundle(factory.make(records, **kw), factory, monkeypatch)
    return w


def test_new_cve_against_existing_software(world):
    """Yesterday product X has no known vulnerability; today a new CVE for X arrives -> exposure."""
    add_asset(world.store, "a1", "WS-001")
    add_asset(world.store, "a2", "WS-002")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.store.install("a2", chrome("123.0.6312.86"))
    world.sync("full")
    assert world.bundle([], bundle_type="baseline").status == "completed"
    assert open_exposures() == []
    imp = world.bundle([chrome_cve("CVE-2026-5001", end_excl="123.0.6312.105", modified="2026-09-03T00:00:00.000")])
    assert imp.status == "completed"
    assert open_exposures() == [("CVE-2026-5001", "Chrome", "123.0.6312.86", "confirmed")]
    with session_scope() as s:
        x = s.scalar(select(Exposure))
        assert x.asset_count == 2 and x.workstation_count == 2 and x.server_count == 0
        assert x.first_unaffected_version == "123.0.6312.105"
        assert x.evidence["matched"][0]["range"] == "< 123.0.6312.105"
        assert x.evidence["observed"][0]["raw_name"] == "Google Chrome"
        assert x.risk_score is not None and x.risk_band in ("high", "medium", "critical", "low")
        ev = s.scalar(select(ExposureEvent).where(ExposureEvent.exposure_id == x.id))
        assert ev.event == "detected" and ev.cause_type == "bundle"


def test_new_software_against_existing_cve(world):
    """Yesterday CVE Y exists; today product Y appears in SWIP for the first time -> exposure."""
    world.sync("full")
    world.bundle([chrome_cve("CVE-2026-5002", end_excl="124.0.0.0", modified="2026-09-02T00:00:00.000")],
                 bundle_type="baseline")
    assert open_exposures() == []
    add_asset(world.store, "a1", "SRV-01", asset_type="server", criticality="critical")
    world.store.install("a1", chrome("123.0.6312.86"))
    stats = world.sync()
    assert stats["mode"] == "full" and stats["observations_touched"] >= 1
    assert open_exposures() == [("CVE-2026-5002", "Chrome", "123.0.6312.86", "confirmed")]
    with session_scope() as s:
        x = s.scalar(select(Exposure))
        assert x.server_count == 1 and x.max_asset_criticality == "critical"
        assert s.scalar(select(ExposureEvent.cause_type).where(ExposureEvent.exposure_id == x.id)) == "swip"


def test_modified_cve_range_now_includes_installed_version(world):
    """Yesterday affected < 10.4; today the source says < 10.8; installed 10.6 must become exposed."""
    from tests.inventory_fixture import dataset
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", dataset.W("7-Zip 10.6 (x64)", "10.6", "Igor Pavlov"))
    world.sync("full")
    v1 = synthetic_cve("CVE-2026-5003", vendor="7-zip", product="7-zip", end_excl="10.4",
                       last_modified="2026-09-02T00:00:00.000")
    world.bundle([v1], bundle_type="baseline")
    assert open_exposures() == []
    v2 = synthetic_cve("CVE-2026-5003", vendor="7-zip", product="7-zip", end_excl="10.8",
                       last_modified="2026-09-05T00:00:00.000")
    world.bundle([v2])
    assert open_exposures() == [("CVE-2026-5003", "7-Zip", "10.6", "confirmed")]
    # and narrowing back (< 10.5) resolves it, with history
    v3 = synthetic_cve("CVE-2026-5003", vendor="7-zip", product="7-zip", end_excl="10.5",
                       last_modified="2026-09-07T00:00:00.000")
    world.bundle([v3])
    assert open_exposures() == []
    with session_scope() as s:
        x = s.scalar(select(Exposure))
        assert x.status == "resolved" and x.resolution_reason == "no_longer_applicable"


def test_software_removal_resolves_and_reinstall_reopens(world):
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.sync("full")
    world.bundle([chrome_cve("CVE-2026-5004", end_excl="124.0", modified="2026-09-02T00:00:00.000")],
                 bundle_type="baseline")
    assert len(open_exposures()) == 1
    from tests.inventory_fixture.dataset import software_id
    world.store.uninstall("a1", software_id(chrome("123.0.6312.86")))
    world.store.install("a1", chrome("124.0.6367.207"))          # upgraded past the fix
    world.sync("incremental")
    assert open_exposures() == []
    with session_scope() as s:
        x = s.scalar(select(Exposure))
        assert x.resolution_reason == "software_not_present"
    world.store.install("a1", chrome("123.0.6312.86"))           # rolled back
    world.sync("incremental")
    assert len(open_exposures()) == 1
    with session_scope() as s:
        assert s.scalar(select(Exposure.reopened_count)) == 1


def test_rejected_cve_resolves_exposure(world):
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.sync("full")
    world.bundle([chrome_cve("CVE-2026-5005", end_excl="124.0", modified="2026-09-02T00:00:00.000")],
                 bundle_type="baseline")
    rej = chrome_cve("CVE-2026-5005", end_excl="124.0", modified="2026-09-04T00:00:00.000", status="Rejected")
    world.bundle([rej])
    assert open_exposures() == []
    with session_scope() as s:
        assert s.scalar(select(Exposure.resolution_reason)) == "vulnerability_rejected"


def test_same_software_matched_once_for_many_assets(world):
    for i in range(30):
        add_asset(world.store, f"a{i}", f"WS-{i:03d}")
        world.store.install(f"a{i}", chrome("123.0.6312.86"))
    world.sync("full")
    world.bundle([chrome_cve("CVE-2026-5006", end_excl="124.0", modified="2026-09-02T00:00:00.000")],
                 bundle_type="baseline")
    with session_scope() as s:
        rows = s.scalars(select(Exposure)).all()
    assert len(rows) == 1 and rows[0].asset_count == 30         # one exposure, propagated to 30 assets


def _running_on(platform_cpe: str) -> list[dict]:
    return [{"operator": "AND", "nodes": [
        {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": True, "matchCriteriaId": "x",
                                                          "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
                                                          "versionEndExcluding": "124.0"}]},
        {"operator": "OR", "negate": False, "cpeMatch": [{"vulnerable": False, "matchCriteriaId": "y",
                                                          "criteria": platform_cpe}]}]}]


def test_and_platform_configuration_resolved_against_host_os(world):
    """Chrome on a Windows workstation: a macOS-only flaw does not apply, a Windows one is confirmed,
    a flaw that runs on specific hardware stays conditional (cannot be checked from inventory)."""
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.sync("full")
    world.bundle([
        chrome_cve("CVE-2026-5007", end_excl="124.0", modified="2026-09-02T00:00:00.000",
                   configurations=_running_on("cpe:2.3:o:apple:macos:-:*:*:*:*:*:*:*")),
        chrome_cve("CVE-2026-5017", end_excl="124.0", modified="2026-09-02T00:00:00.000",
                   configurations=_running_on("cpe:2.3:o:microsoft:windows:-:*:*:*:*:*:*:*")),
        chrome_cve("CVE-2026-5027", end_excl="124.0", modified="2026-09-02T00:00:00.000",
                   configurations=_running_on("cpe:2.3:h:google:pixelbook:-:*:*:*:*:*:*:*")),
    ], bundle_type="baseline")
    assert open_exposures() == [("CVE-2026-5017", "Chrome", "123.0.6312.86", "confirmed"),
                                ("CVE-2026-5027", "Chrome", "123.0.6312.86", "conditional")]


def test_unsupported_configuration_goes_to_review_not_dropped(world):
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.sync("full")
    configs = [{"nodes": [{"operator": "OR", "negate": True, "cpeMatch": [
        {"vulnerable": True, "matchCriteriaId": "x", "criteria": "cpe:2.3:a:google:chrome:*:*:*:*:*:*:*:*",
         "versionEndExcluding": "124.0"}]}]}]
    world.bundle([chrome_cve("CVE-2026-5008", end_excl="124.0", modified="2026-09-02T00:00:00.000",
                             configurations=configs)], bundle_type="baseline")
    assert open_exposures() == []
    with session_scope() as s:
        r = s.scalar(select(ApplicabilityReview))
        assert r.kind == "unsupported_configuration" and r.status == "open"
        assert "negated node" in " ".join(r.detail["reasons"])


def test_unanalysed_cve_with_cna_data_opens_review(world):
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.sync("full")
    rec = chrome_cve("CVE-2026-5009", end_excl="124.0", modified="2026-09-02T00:00:00.000",
                     status="Awaiting Analysis", configurations=[])
    rec["cve"]["affected"] = [{"source": "chrome-cve-admin@google.com", "affectedData": [
        {"vendor": "Google", "product": "Chrome", "versions": [{"version": "0", "lessThan": "124.0", "status": "affected",
                                                               "versionType": "custom"}]}]}]
    world.bundle([rec], bundle_type="baseline")
    assert open_exposures() == []                                 # never a confirmed finding on its own
    with session_scope() as s:
        r = s.scalar(select(ApplicabilityReview))
        assert r.kind == "not_analyzed" and r.detail["cna"][0]["product"] == "Chrome"
    # NVD later analyses it -> real exposure, review obsolete
    world.bundle([chrome_cve("CVE-2026-5009", end_excl="124.0", modified="2026-09-06T00:00:00.000")])
    assert len(open_exposures()) == 1
    with session_scope() as s:
        assert s.scalar(select(ApplicabilityReview.status)) == "obsolete"


def test_low_confidence_identity_needs_review_not_finding(world):
    from tests.inventory_fixture import dataset
    add_asset(world.store, "a1", "WS-001")
    teams = dataset.W("Microsoft Teams", "1.6.00.4472", "Microsoft Corporation")
    world.store.install("a1", teams)
    teams_cve = synthetic_cve("CVE-2026-5010", vendor="microsoft", product="teams", end_excl="1.7",
                              last_modified="2026-09-02T00:00:00.000")
    world.bundle([teams_cve], bundle_type="baseline")
    world.sync("full")
    with session_scope() as s:
        o = s.scalar(select(SoftwareObservation))
        assert o.resolution_status == "needs_review" and o.resolution_confidence == pytest.approx(0.75)
        assert o.resolution_evidence["candidates"][0]["cpe"].startswith("cpe:2.3:a:microsoft:teams")
    assert open_exposures() == []


def test_full_reconciliation_repairs_lost_exposure(world):
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.sync("full")
    world.bundle([chrome_cve("CVE-2026-5011", end_excl="124.0", modified="2026-09-02T00:00:00.000")],
                 bundle_type="baseline")
    with session_scope() as s:
        s.execute(text("DELETE FROM exposure"))                      # simulate a lost event / importer bug
    assert open_exposures() == []
    from app.jobs.registry import JobContext
    result = run_reconciliation(JobContext(0, "test", 1), {"trigger": "manual"})
    assert result["created"] == 1
    assert len(open_exposures()) == 1
    with session_scope() as s:
        run = s.scalar(select(ReconciliationRun))
        assert run.status == "completed" and run.created == 1 and run.drift[0]["change"] == "created"
    # a second run finds nothing to correct
    result = run_reconciliation(JobContext(0, "test", 1), {"trigger": "manual"})
    assert result["created"] == 0 and result["resolved"] == 0 and result["changed"] == 0


def test_kev_listing_raises_risk(world):
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", chrome("123.0.6312.86"))
    world.sync("full")
    world.bundle([chrome_cve("CVE-2026-5012", end_excl="124.0", modified="2026-09-02T00:00:00.000", score=6.5)],
                 bundle_type="baseline")
    with session_scope() as s:
        before = s.scalar(select(Exposure.risk_score))
    world.bundle([], kev=kev_catalog("2026.09.05", [kev_entry("CVE-2026-5012", "Google", "Chromium")]))
    with session_scope() as s:
        x = s.scalar(select(Exposure))
    assert x.risk_score >= 75 > before and x.risk_band == "critical"


def test_identity_re_resolved_when_intelligence_arrives_later(world):
    """Inventory first (empty knowledge base -> unmapped), intelligence later -> suggestion appears."""
    from tests.inventory_fixture import dataset
    add_asset(world.store, "a1", "WS-001")
    world.store.install("a1", dataset.W("Microsoft Teams", "1.6.00.4472", "Microsoft Corporation"))
    world.sync("full")
    with session_scope() as s:
        assert s.scalar(select(SoftwareObservation.resolution_status)) == "unmapped"
    world.bundle([synthetic_cve("CVE-2026-5013", vendor="microsoft", product="teams", end_excl="1.7",
                                last_modified="2026-09-02T00:00:00.000")], bundle_type="baseline")
    with session_scope() as s:
        o = s.scalar(select(SoftwareObservation))
        assert o.resolution_status == "needs_review"
        assert o.resolution_evidence["candidates"][0]["cpe"].startswith("cpe:2.3:a:microsoft:teams")
    assert open_exposures() == []                         # still not a finding without an analyst
