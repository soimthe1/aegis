"""Bundle import pipeline against PostgreSQL: baseline, delta, duplicates, conflicts, gaps, recovery,
corruption, bad signatures, restart after a crash."""
from pathlib import Path

import pytest
from sqlalchemy import select

from app.bundles import coverage
from app.db import session_scope
from app.models import (Bundle, BundleImportError, BundleImportStage, CpeMatch, KevEntry, SourceState, StagedRecord,
                        Vulnerability, VulnerabilityRevision)
from tests.helpers import KeyPair, epss_csv, kev_catalog, kev_entry, nvd_record, synthetic_cve
from tests.integration.support import BundleFactory, count, import_bundle

pytestmark = pytest.mark.usefixtures("db")


@pytest.fixture()
def factory(tmp_path):
    return BundleFactory(tmp_path)


def _baseline(factory, monkeypatch):
    records = [nvd_record("CVE-2021-44228"), nvd_record("CVE-2024-3094"), nvd_record("CVE-2023-4863")]
    kev = kev_catalog("2026.09.01", [kev_entry("CVE-2021-44228", "Apache", "Log4j2", "2021-12-10")])
    epss = epss_csv("2026-09-01", {"CVE-2021-44228": (0.94358, 0.99961), "CVE-2024-3094": (0.84, 0.99)})
    return import_bundle(factory.make(records, bundle_type="baseline", kev=kev, epss=epss), factory, monkeypatch)


def test_baseline_import(factory, monkeypatch):
    imp = _baseline(factory, monkeypatch)
    assert imp.status == "completed", (imp.error_code, imp.error_message)
    assert imp.signature["status"] == "valid" and imp.signature["key_id"] == "it-2026-01"
    assert count(Vulnerability) == 3 and count(VulnerabilityRevision) == 3
    assert count(StagedRecord) == 0                              # staging cleaned after merge
    with session_scope() as s:
        log4j = s.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2021-44228"))
        assert log4j.kev and log4j.epss == pytest.approx(0.94358) and log4j.severity == "critical"
        assert float(log4j.cvss_score) == 10.0 and log4j.applicability_status == "analyzed"
        assert s.scalar(select(SourceState).where(SourceState.provider == "kev")).dataset_version == "2026.09.01"
        stages = {st.stage: st.status for st in s.scalars(select(BundleImportStage).where(
            BundleImportStage.import_id == imp.id))}
        assert all(v == "done" for v in stages.values()), stages
        assert s.scalar(select(Bundle)).status == "imported"
        assert coverage.intelligence_completeness(s)["state"] == "complete"
    assert count(CpeMatch) > 10
    assert Path(imp.archive_path).exists() and "archive" in imp.archive_path


def test_duplicate_bundle_is_a_noop(factory, monkeypatch, tmp_path):
    path = factory.make([nvd_record("CVE-2024-3094")], bundle_type="baseline")
    first = import_bundle(path, factory, monkeypatch)
    assert first.status == "completed"
    second = import_bundle(path, factory, monkeypatch)            # byte-identical file again
    assert second.status == "duplicate"
    assert count(Vulnerability) == 1 and count(VulnerabilityRevision) == 1


def test_same_bundle_repacked_is_duplicate(factory, monkeypatch):
    path = factory.make([nvd_record("CVE-2024-3094")], bundle_type="baseline")
    import_bundle(path, factory, monkeypatch)
    # same signed content, different archive bytes (re-compressed)
    from tests.helpers import tool
    sz = tool()
    src = path.parent / "src"
    sz.extract(path, src)
    repacked = path.parent / "re" / path.name
    repacked.parent.mkdir()
    sz.create(repacked, src, sorted(p.relative_to(src).as_posix() for p in src.rglob("*") if p.is_file()), level=1)
    again = import_bundle(repacked, factory, monkeypatch)
    assert again.status == "duplicate"
    assert count(VulnerabilityRevision) == 1


def test_sequence_conflict_rejected_and_quarantined(factory, monkeypatch):
    import_bundle(factory.make([nvd_record("CVE-2024-3094")], bundle_type="baseline"), factory, monkeypatch)
    other = factory.make([nvd_record("CVE-2023-4863")], sequence=1, previous=None)   # new bundle id, same sequence
    imp = import_bundle(other, factory, monkeypatch)
    assert imp.status == "rejected" and imp.error_code == "SEQUENCE_CONFLICT"
    assert "quarantine" in imp.archive_path and Path(imp.archive_path).exists()
    assert Path(imp.archive_path + ".reason.json").exists()
    assert count(Vulnerability) == 1


def test_tampered_bundle_never_touches_knowledge_base(factory, monkeypatch):
    import_bundle(factory.make([nvd_record("CVE-2024-3094")], bundle_type="baseline"), factory, monkeypatch)

    def tamper(stage):
        p = stage / "data/nvd/cve-000001.ndjson"
        p.write_bytes(p.read_bytes().replace(b"Analyzed", b"Analyzeb"))
    imp = import_bundle(factory.make([nvd_record("CVE-2021-44228")], tamper=tamper), factory, monkeypatch)
    assert imp.status == "rejected" and imp.error_code == "CHECKSUM_MISMATCH"
    assert count(Vulnerability) == 1
    with session_scope() as s:
        err = s.scalar(select(BundleImportError).where(BundleImportError.import_id == imp.id))
        assert err.code == "CHECKSUM_MISMATCH" and err.detail["hint"]


def test_bad_signature_rejected(factory, monkeypatch, tmp_path):
    rogue = BundleFactory(tmp_path / "rogue", KeyPair("it-2026-01"))         # same key id, wrong key
    path = rogue.make([nvd_record("CVE-2024-3094")], bundle_type="baseline")
    imp = import_bundle(path, factory, monkeypatch)
    assert imp.status == "rejected" and imp.error_code == "SIGNATURE_INVALID"
    assert count(Vulnerability) == 0


def test_malformed_record_rejects_whole_bundle(factory, monkeypatch):
    bad = synthetic_cve("CVE-2026-9000", vendor="v", product="p", last_modified="2026-09-02T00:00:00.000")
    bad["cve"]["vulnStatus"] = None
    bad["cve"]["id"] = "not-a-cve-id"
    imp = import_bundle(factory.make([nvd_record("CVE-2024-3094"), bad], bundle_type="baseline"), factory, monkeypatch)
    assert imp.status == "rejected" and imp.error_code == "RECORD_INVALID"
    assert count(Vulnerability) == 0 and count(StagedRecord) == 0


def test_missing_delta_degrades_until_recovery(factory, monkeypatch):
    def cve(n, day):
        return synthetic_cve(f"CVE-2026-100{n}", vendor="acme", product="widget", end_excl="2.0",
                             last_modified=f"2026-09-{day:02d}T00:00:00.000")
    assert import_bundle(factory.make([cve(1, 1)], bundle_type="baseline", days=1), factory, monkeypatch).status == "completed"
    assert import_bundle(factory.make([cve(2, 2)], days=2), factory, monkeypatch).status == "completed"
    factory.make([cve(3, 3)], days=3)                               # sequence 3 produced but never transferred
    imp4 = import_bundle(factory.make([cve(4, 4)], days=4), factory, monkeypatch)
    assert imp4.status == "completed"                             # imported anyway (idempotent upserts)
    assert imp4.gap_report["missing_before"] == [3] and imp4.gap_report["opens_coverage_gap"]
    with session_scope() as s:
        state = coverage.intelligence_completeness(s)
    assert state["state"] == "degraded"
    nvd = state["providers"][0]
    assert len(nvd["gaps"]) == 1 and nvd["gaps"][0]["after_sequence"] == 2 and nvd["gaps"][0]["before_sequence"] == 4
    assert state["missing_sequences"][0]["missing"] == [3]
    # recovery delta from sequence 2's to_state, carrying the latest records in that window
    rec = factory.make([cve(3, 3), cve(4, 4)], days=5, from_ts=factory.last_to.replace(day=3),
                       recovery="sequence 3 lost in transfer", covers=[3])
    imp5 = import_bundle(rec, factory, monkeypatch)
    assert imp5.status == "completed"
    with session_scope() as s:
        state = coverage.intelligence_completeness(s)
    assert state["state"] == "complete", state
    assert state["missing_sequences"][0]["recovered_by_recovery_bundle"] == [3]
    assert state["unresolved_missing_sequences"] == 0
    assert count(Vulnerability) == 4


def test_out_of_order_record_cannot_regress(factory, monkeypatch):
    new = synthetic_cve("CVE-2026-2000", vendor="acme", product="widget", end_excl="3.0", score=9.8,
                        last_modified="2026-09-05T00:00:00.000")
    old = synthetic_cve("CVE-2026-2000", vendor="acme", product="widget", end_excl="2.0", score=5.0,
                        last_modified="2026-09-02T00:00:00.000")
    import_bundle(factory.make([new], bundle_type="baseline"), factory, monkeypatch)
    imp = import_bundle(factory.make([old]), factory, monkeypatch)
    assert imp.status == "completed" and imp.stats["nvd"]["stale"] == 1
    with session_scope() as s:
        v = s.scalar(select(Vulnerability))
        assert float(v.cvss_score) == 9.8 and v.revision_count == 1


def test_older_kev_snapshot_not_applied(factory, monkeypatch):
    k_new = kev_catalog("2026.09.10", [kev_entry("CVE-2024-3094")])
    k_old = kev_catalog("2026.09.01", [])
    import_bundle(factory.make([nvd_record("CVE-2024-3094")], bundle_type="baseline", kev=k_new), factory, monkeypatch)
    imp = import_bundle(factory.make([], kev=k_old), factory, monkeypatch)
    assert imp.stats["kev"]["skipped_older_snapshot"]
    with session_scope() as s:
        assert s.scalar(select(KevEntry)).present


def test_revision_history_and_kev_removal(factory, monkeypatch):
    v1 = synthetic_cve("CVE-2026-3000", vendor="acme", product="widget", end_excl="10.4", score=7.5,
                       last_modified="2026-09-02T00:00:00.000")
    v2 = synthetic_cve("CVE-2026-3000", vendor="acme", product="widget", end_excl="10.8", score=9.1,
                       last_modified="2026-09-06T00:00:00.000")
    import_bundle(factory.make([v1], bundle_type="baseline", kev=kev_catalog("2026.09.02", [kev_entry("CVE-2026-3000")])),
                  factory, monkeypatch)
    imp = import_bundle(factory.make([v2], kev=kev_catalog("2026.09.06", [])), factory, monkeypatch)
    assert imp.stats["nvd"]["modified"] == 1 and imp.stats["kev"]["removed"] == 1
    with session_scope() as s:
        revs = s.scalars(select(VulnerabilityRevision).order_by(VulnerabilityRevision.revision)).all()
        assert [r.revision for r in revs] == [1, 2]
        assert revs[1].change_summary["cvss"] == ["3.1 7.5", "3.1 9.1"]
        assert revs[1].change_summary["applicability"]
        v = s.scalar(select(Vulnerability))
        assert not v.kev and v.current_revision_id == revs[1].id


def test_restart_after_crash_during_merge(factory, monkeypatch):
    from app.bundles import merge
    path = factory.make([nvd_record("CVE-2024-3094"), nvd_record("CVE-2021-44228")], bundle_type="baseline")
    real = merge.merge_kev

    def boom(*a, **k):
        raise RuntimeError("worker killed mid-merge")
    monkeypatch.setattr(merge, "merge_kev", boom)
    imp = import_bundle(path, factory, monkeypatch)
    assert imp.status == "failed"
    assert count(Vulnerability) == 0                            # NVD part of the merge rolled back too
    with session_scope() as s:
        staged = s.scalar(select(BundleImportStage.status).where(BundleImportStage.import_id == imp.id,
                                                                 BundleImportStage.stage == "staged"))
    assert staged == "done"                                       # staging checkpoint survives
    monkeypatch.setattr(merge, "merge_kev", real)
    from app.bundles import importer
    from app.jobs.registry import JobContext
    importer.run_import(JobContext(job_id=imp.job_id, worker_id="test", attempt=2), {"import_id": imp.id})
    with session_scope() as s:
        from app.models import BundleImport
        again = s.get(BundleImport, imp.id)
    assert again.status == "completed"
    assert count(Vulnerability) == 2 and count(VulnerabilityRevision) == 2


def test_retry_after_transient_failure_clears_the_error(factory, monkeypatch):
    """A failed attempt (e.g. work dir locked) followed by a successful retry must not leave the old error on the row."""
    from app.bundles import importer
    from app.bundles.errors import BundleImportFailed
    from app.jobs.registry import JobContext
    from app.models import BundleImport
    real = importer._pipeline
    calls = {"n": 0}

    def flaky(ctx, import_id):
        calls["n"] += 1
        if calls["n"] == 1:
            raise BundleImportFailed("EXTRACT_TARGET_NOT_EMPTY", "work dir busy")
        return real(ctx, import_id)

    monkeypatch.setattr(importer, "_pipeline", flaky)
    imp = import_bundle(factory.make([nvd_record("CVE-2024-3094")], bundle_type="baseline"), factory, monkeypatch)
    assert imp.status == "failed" and imp.error_code == "EXTRACT_TARGET_NOT_EMPTY"
    importer.run_import(JobContext(job_id=imp.job_id, worker_id="test", attempt=2), {"import_id": imp.id})
    with session_scope() as s:
        again = s.get(BundleImport, imp.id)
        assert again.status == "completed" and again.error_code is None and again.error_message is None
        assert s.scalar(select(BundleImportError.id).where(BundleImportError.import_id == imp.id).limit(1))  # history kept
