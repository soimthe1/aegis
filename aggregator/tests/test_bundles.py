"""End-to-end in fixture mode: real Postgres, real 7-Zip, signature + hashes + schema re-verified."""
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import select, text

from aggregator import archive
from aggregator.bundles import BundleError, build_bundle, mark_transferred, pending_transfer, recovery_plan
from aggregator.models import Bundle, NvdCve, ProviderState
from aggregator.providers.base import ProviderValidationError
from aggregator.providers.nvd import compact
from aggregator.models import SyncRun
from aggregator.sync import SourceMismatch, run_sync
from aggregator.verify import verify_bundle

UTC = timezone.utc


def sync_all(db):
    return {p: run_sync(db, p) for p in ("nvd", "kev", "epss")}


def nvd_fixture(db) -> Path:
    return db.settings.path(db.settings.cfg.providers.nvd.fixture_path) / "cves-page-0001.json"


def modify_fixture(db, cve_id: str, when: datetime, new_description: str) -> None:
    path = nvd_fixture(db)
    page = json.loads(path.read_text(encoding="utf-8"))
    for v in page["vulnerabilities"]:
        if v["cve"]["id"] == cve_id:
            v["cve"]["lastModified"] = when.strftime("%Y-%m-%dT%H:%M:%S.") + f"{when.microsecond // 1000:03d}"
            v["cve"]["descriptions"][0]["value"] = new_description
    path.write_text(json.dumps(page, ensure_ascii=False, indent=2), encoding="utf-8")


def open_bundle(path: Path, out: Path, seven_zip: str) -> dict:
    archive.SevenZip(seven_zip).extract(path, out)
    return json.loads((out / "manifest.json").read_text(encoding="utf-8"))


def nvd_lines(out: Path) -> list[dict]:
    lines = []
    for f in sorted((out / "data" / "nvd").glob("*.ndjson")) if (out / "data" / "nvd").exists() else []:
        lines += [json.loads(line) for line in f.read_text(encoding="utf-8").splitlines()]
    return lines


def test_baseline_delta_recovery_round_trip(db, tmp_path, seven_zip, signing_keypair):
    _, public_key = signing_keypair
    seven = archive.SevenZip(seven_zip)
    sync_all(db)

    # ---- baseline --------------------------------------------------------------------------------
    base = build_bundle(db, "baseline")
    base_path = Path(base["file"])
    assert base_path.parent == db.settings.dispatch_dir and base_path.exists()
    assert base_path.name.endswith("-000001-baseline-c1.7z")
    assert Path(f"{base_path}.sha256").read_text() == f"{base['sha256']}  {base_path.name}\n"
    assert not list(db.settings.dispatch_dir.glob("*.partial"))
    report = verify_bundle(base_path, public_key, seven)
    assert report["sequence"] == 1 and report["previous_sequence"] is None and report["result"] == "OK"
    out = tmp_path / "b1"
    m1 = open_bundle(base_path, out, seven_zip)
    assert m1["baseline"] == {"baseline_id": m1["bundle_id"], "baseline_sequence": 1}
    assert m1["providers"]["nvd"]["from_state"] is None
    assert m1["providers"]["epss"]["to_state"] == {"score_date": "2026-10-07", "model_version": "v2026.06.15"}
    lines = nvd_lines(out)
    assert len(lines) == 21 and m1["providers"]["nvd"]["record_counts"]["rejected"] == 1
    keys = [(r["cve"]["lastModified"], r["cve"]["id"]) for r in lines]
    assert keys == sorted(keys)  # sorted by lastModified, then id
    # KEV / EPSS shipped byte-identical to the source files
    fx = db.settings.path(db.settings.cfg.providers.kev.fixture_path)
    assert (out / "data/kev/known_exploited_vulnerabilities.json").read_bytes() == fx.read_bytes()

    # ---- nothing changed: delta skipped ---------------------------------------------------------
    run_sync(db, "nvd")
    assert build_bundle(db, "delta")["status"] == "skipped"

    # ---- one record changes at the source -> delta with only that record ------------------------
    changed_at = datetime.now(UTC) - timedelta(minutes=1)
    modify_fixture(db, "CVE-2021-44228", changed_at, "Log4Shell (modified for the test)")
    s = run_sync(db, "nvd")
    assert s["modified"] == 1 and s["new"] == 0
    delta = build_bundle(db, "delta")
    assert delta["sequence"] == 2 and delta["previous_sequence"] == 1
    d_path = Path(delta["file"])
    verify_bundle(d_path, public_key, seven)
    out2 = tmp_path / "b2"
    m2 = open_bundle(d_path, out2, seven_zip)
    assert [r["cve"]["id"] for r in nvd_lines(out2)] == ["CVE-2021-44228"]
    assert nvd_lines(out2)[0]["cve"]["descriptions"][0]["value"] == "Log4Shell (modified for the test)"
    assert m2["providers"]["nvd"]["from_state"] == m1["providers"]["nvd"]["to_state"]
    assert m2["providers"]["nvd"]["to_state"]["last_modified"] > m1["providers"]["nvd"]["to_state"]["last_modified"]
    assert m2["providers"]["nvd"]["record_counts"] == {"total": 1, "new": 0, "modified": 1, "rejected": 0}
    assert m2["baseline"] == m1["baseline"] and m2["bundle_type"] == "delta"
    assert m2["providers"]["kev"]["record_counts"]["total"] == 19  # snapshots always complete
    assert m2["recovery"]["is_recovery"] is False

    # ---- a forced (empty) delta still chains --------------------------------------------------
    forced = build_bundle(db, "delta", force=True)
    assert forced["sequence"] == 3 and forced["previous_sequence"] == 2 and forced["records"]["nvd"] == 0
    m3 = open_bundle(Path(forced["file"]), tmp_path / "b3", seven_zip)
    assert not [f for f in m3["files"] if f["provider"] == "nvd"]

    # ---- recovery from sequence 1: production lost 2 and 3 ------------------------------------
    rec = build_bundle(db, "recovery", from_sequence=1, reason="production reported a gap after 1")
    m4 = open_bundle(Path(rec["file"]), tmp_path / "b4", seven_zip)
    verify_bundle(Path(rec["file"]), public_key, seven)
    assert m4["recovery"] == {"is_recovery": True, "reason": "production reported a gap after 1", "covers_sequences": [2, 3]}
    assert m4["sequence"] == 4 and m4["previous_sequence"] == 3 and m4["bundle_type"] == "delta"
    assert m4["providers"]["nvd"]["from_state"] == m1["providers"]["nvd"]["to_state"]
    assert [r["cve"]["id"] for r in nvd_lines(tmp_path / "b4")] == ["CVE-2021-44228"]

    # ---- transfer bookkeeping ------------------------------------------------------------------
    with db.session() as session:
        assert [b.sequence for b in pending_transfer(session, db.settings.cfg.producer.id)] == [1, 2, 3, 4]
        first = session.scalars(select(Bundle).where(Bundle.sequence == 1)).one()
    assert mark_transferred(db, first.id, "tester") and not mark_transferred(db, first.id, "tester")
    with db.session() as session:
        assert [b.sequence for b in pending_transfer(session, db.settings.cfg.producer.id)] == [2, 3, 4]

    # ---- a new baseline supersedes untransferred bundles ----------------------------------------
    b5 = build_bundle(db, "baseline")
    assert b5["sequence"] == 5 and b5["previous_sequence"] == 4
    with db.session() as session:
        statuses = {b.sequence: b.status for b in session.scalars(select(Bundle))}
    assert statuses == {1: "dispatched", 2: "superseded", 3: "superseded", 4: "superseded", 5: "dispatched"}
    d6 = build_bundle(db, "delta", force=True)
    m6 = open_bundle(Path(d6["file"]), tmp_path / "b6", seven_zip)
    assert m6["baseline"]["baseline_sequence"] == 5


def test_recovery_from_timestamp_selects_covered_sequences(db, seven_zip):
    sync_all(db)
    build_bundle(db, "baseline")
    modify_fixture(db, "CVE-2024-3094", datetime.now(UTC) - timedelta(seconds=30), "xz changed")
    run_sync(db, "nvd")
    build_bundle(db, "delta")
    with db.session() as session:
        frm, since, covers = recovery_plan(session, db.settings.cfg.producer.id,
                                           from_timestamp=datetime(2026, 1, 1, tzinfo=UTC))
        assert covers == [1, 2] and frm == datetime(2026, 1, 1, tzinfo=UTC) and since is None
        with pytest.raises(BundleError):
            recovery_plan(session, db.settings.cfg.producer.id, from_sequence=99)
    rec = build_bundle(db, "recovery", from_timestamp=datetime(2026, 1, 1, tzinfo=UTC), reason="rebuild window")
    # every fixture record was modified at the source after 2026-01-01, so all are shipped again
    assert rec["records"]["nvd"] == 21
    with pytest.raises(BundleError, match="reason"):
        build_bundle(db, "recovery", from_sequence=1, reason="  ")


def test_delta_requires_baseline_and_baseline_requires_complete_corpus(db, seven_zip):
    sync_all(db)
    with pytest.raises(BundleError, match="no baseline"):
        build_bundle(db, "delta")
    with db.session() as s:
        s.get(ProviderState, "nvd").baseline_complete = False
    with pytest.raises(BundleError, match="complete-corpus"):
        build_bundle(db, "baseline")
    assert build_bundle(db, "baseline", allow_incomplete=True)["sequence"] == 1


def test_malformed_provider_data_fails_bundle_without_partial_dispatch(db, seven_zip):
    sync_all(db)
    # Corrupt the stored KEV snapshot on disk: the bundle must fail and dispatch nothing.
    snap = next((db.settings.snapshot_dir / "kev").glob("*.json"))
    snap.write_text('{"title": "x"}', encoding="utf-8")
    with pytest.raises(ProviderValidationError, match="corrupted"):
        build_bundle(db, "baseline")
    assert not db.settings.dispatch_dir.exists() or not list(db.settings.dispatch_dir.iterdir())
    assert not list(db.settings.work_dir.glob("*")) or all(p.name == "downloads" for p in db.settings.work_dir.iterdir())
    with db.session() as s:
        failed = s.scalars(select(Bundle)).one()
    assert failed.status == "failed" and failed.sequence is None and "corrupted" in failed.error
    # Restore KEV (a sync re-stores a snapshot whose file is marked missing), then corrupt one NVD row.
    with db.engine.begin() as c:
        c.execute(text("UPDATE snapshots SET file_present = false WHERE provider = 'kev'"))
    run_sync(db, "kev")
    with db.engine.begin() as c:
        c.execute(text("""UPDATE nvd_cve SET raw = '{"cve":{"id":"CVE-2021-44228"}}' WHERE cve_id = 'CVE-2021-44228'"""))
    with pytest.raises(ProviderValidationError):
        build_bundle(db, "baseline")
    assert not list(db.settings.dispatch_dir.glob("*")) if db.settings.dispatch_dir.exists() else True


def test_malformed_source_fails_sync_and_keeps_cursor(db):
    run_sync(db, "nvd")
    with db.session() as s:
        cursor = s.get(ProviderState, "nvd").cursor
    path = nvd_fixture(db)
    page = json.loads(path.read_text(encoding="utf-8"))
    page["vulnerabilities"].append({"cve": {"id": "CVE-2026-0001", "lastModified": "not-a-date"}})
    page["vulnerabilities"][-1]["cve"]["lastModified"] = datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000")
    page["vulnerabilities"].append({"cve": {"lastModified": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%S.000")}})
    path.write_text(json.dumps(page), encoding="utf-8")
    with pytest.raises(ProviderValidationError):
        run_sync(db, "nvd")
    with db.session() as s:
        st = s.get(ProviderState, "nvd")
        assert st.cursor == cursor and st.consecutive_failures == 1 and st.validation_status == "invalid"
        assert "valid cve.id" in st.last_error
        assert s.get(NvdCve, "CVE-2026-0001") is None  # nothing from the failing page stored

    kev = db.settings.path(db.settings.cfg.providers.kev.fixture_path)
    data = json.loads(kev.read_text(encoding="utf-8"))
    data["count"] += 5
    kev.write_text(json.dumps(data), encoding="utf-8")
    with pytest.raises(ProviderValidationError, match="count"):
        run_sync(db, "kev")


def test_store_classification_and_reconcile_drift(db):
    run_sync(db, "nvd")
    rec_id = "CVE-2023-23397"
    # Drift: the source content changes without a lastModified bump -> only reconcile notices it.
    path = nvd_fixture(db)
    page = json.loads(path.read_text(encoding="utf-8"))
    original = next(v for v in page["vulnerabilities"] if v["cve"]["id"] == rec_id)
    original["cve"]["descriptions"][0]["value"] += " (silently edited)"
    path.write_text(json.dumps(page, ensure_ascii=False), encoding="utf-8")
    inc = run_sync(db, "nvd")
    assert inc["drift"] == 0 and inc["fetched"] == 0  # its lastModified is older than the cursor window
    rec = run_sync(db, "nvd", "reconcile")
    assert rec["mode"] == "reconcile" and rec["drift"] == 1 and rec["unchanged"] == 20
    with db.session() as s:
        row = s.get(NvdCve, rec_id)
        assert "(silently edited)" in row.raw["cve"]["descriptions"][0]["value"]
        st = s.get(ProviderState, "nvd")
        assert st.last_reconcile_drift == 1
    # the stored text is exactly the compact source serialization
    with db.engine.connect() as c:
        stored = c.execute(text("SELECT raw::text FROM nvd_cve WHERE cve_id = :i"), {"i": rec_id}).scalar()
    assert stored == compact(original)


def test_repaired_records_reach_the_next_delta(db, seven_zip):
    """Records changed locally after the last bundle (late NVD arrival, reconcile repair) are shipped
    even though their lastModified lies before from_state."""
    sync_all(db)
    build_bundle(db, "baseline")
    path = nvd_fixture(db)
    page = json.loads(path.read_text(encoding="utf-8"))
    next(v for v in page["vulnerabilities"] if v["cve"]["id"] == "CVE-2017-0144")["cve"]["descriptions"][0]["value"] += "!"
    path.write_text(json.dumps(page, ensure_ascii=False), encoding="utf-8")
    run_sync(db, "nvd", "reconcile")
    delta = build_bundle(db, "delta")
    assert delta["records"]["nvd"] == 1


def test_sequence_is_never_reused_after_a_failed_build(db, seven_zip, monkeypatch):
    sync_all(db)
    assert build_bundle(db, "baseline")["sequence"] == 1
    from aggregator import bundles as mod

    def broken(*a, **k):
        raise mod.BundleError("simulated 7-Zip failure")

    monkeypatch.setattr(mod, "_check_archive", broken)
    with pytest.raises(BundleError, match="simulated"):
        build_bundle(db, "delta", force=True)
    monkeypatch.undo()
    d = build_bundle(db, "delta", force=True)
    assert d["sequence"] == 3 and d["previous_sequence"] == 1  # 2 was burned, chain stays intact
    names = sorted(p.name for p in db.settings.dispatch_dir.glob("*.7z"))
    assert len(names) == 2 and "000002" not in "".join(names)


def test_nvd_files_split_at_line_limit(db, tmp_path, seven_zip):
    from .conftest import make_settings
    from aggregator.db import Database

    s = make_settings(tmp_path, lambda d: d["bundles"].update(nvd_lines_per_file=5))
    small = Database(s)
    try:
        for p in ("nvd", "kev", "epss"):
            run_sync(small, p)
        b = build_bundle(small, "baseline")
        m = open_bundle(Path(b["file"]), tmp_path / "split", seven_zip)
        nvd_files = [f for f in m["files"] if f["provider"] == "nvd"]
        assert [f["path"] for f in nvd_files] == [f"data/nvd/cve-{i:06d}.ndjson" for i in range(1, 6)]
        assert [f["records"] for f in nvd_files] == [5, 5, 5, 5, 1]
        all_lines = nvd_lines(tmp_path / "split")
        keys = [(r["cve"]["lastModified"], r["cve"]["id"]) for r in all_lines]
        assert keys == sorted(keys) and len(keys) == 21
    finally:
        small.dispose()


def test_sync_refuses_to_mix_live_and_fixture_data(db):
    """Regression (2026-10-12): a fixture-mode scheduler run on the live database moved the NVD cursor to 'now'
    with zero records and the next delta bundle claimed coverage it did not contain."""
    run_sync(db, "nvd")
    with db.session() as s:
        st = s.get(ProviderState, "nvd")
        assert st.source == "fixture"
        cursor = st.cursor
        st.source = "live"                                   # as if the stored corpus came from the real NVD API
        runs = s.scalar(select(text("count(*)")).select_from(SyncRun))
    with pytest.raises(SourceMismatch, match="holds live data"):
        run_sync(db, "nvd")
    with db.session() as s:
        st = s.get(ProviderState, "nvd")
        assert st.cursor == cursor and st.source == "live"  # nothing moved
        assert s.scalar(select(text("count(*)")).select_from(SyncRun)) == runs  # not even a run row


def test_contract_sample_for_the_manager(db, tmp_path, seven_zip, signing_keypair):
    """A real baseline + delta from this producer. With CONTRACT_SAMPLE_DIR set, the two archives and a
    consumer trust store are copied there; the manager's test_cross_repo imports them."""
    import os
    import shutil
    _, public_key = signing_keypair
    sync_all(db)
    base = build_bundle(db, "baseline")
    modify_fixture(db, "CVE-2021-44228", datetime.now(UTC) - timedelta(minutes=1), "Log4Shell (contract sample)")
    run_sync(db, "nvd")
    delta = build_bundle(db, "delta")
    for b in (base, delta):
        assert verify_bundle(Path(b["file"]), public_key, archive.SevenZip(seven_zip))["result"] == "OK"
    out = os.environ.get("CONTRACT_SAMPLE_DIR")
    if out:
        for b in (base, delta):
            shutil.copy(b["file"], out)
        entry = {"key_id": db.settings.cfg.signing.key_id, "algorithm": "Ed25519", "public_key": public_key,
                 "status": "active", "not_before": "2026-01-01T00:00:00Z", "not_after": None}
        Path(out, "trust.json").write_text(json.dumps({"keys": [entry]}), encoding="utf-8")
