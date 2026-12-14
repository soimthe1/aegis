"""REST API end to end: auth, CSRF, RBAC and every major screen's endpoints on real data."""
from datetime import date, timedelta

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.db import session_scope
from app.jobs.registry import JobContext
from app.models import Job, UserAccount
from tests.helpers import kev_catalog, kev_entry, synthetic_cve
from tests.integration.support import BundleFactory, add_asset, empty_store, import_bundle

pytestmark = pytest.mark.usefixtures("db")
PASSWORD = "correct horse battery staple"


@pytest.fixture()
def env(tmp_path, monkeypatch):
    from app.auth.core import hash_password
    from app.bootstrap import ensure_builtin
    from app.config import settings
    from app.inventory.sync import run_sync
    from tests.inventory_fixture import dataset
    monkeypatch.setattr(settings.cfg.auth, "ldap", settings.cfg.auth.ldap.model_copy(update={
        "enabled": True, "server_uri": "ldaps://dc.test:636", "domain": "test", "base_dn": "DC=test"}))
    pw_hash = hash_password(PASSWORD)
    with session_scope() as s:
        ensure_builtin(s)
        for u, role in (("analyst", "security_analyst"), ("approver", "risk_approver"), ("viewer", "read_only"),
                        ("root", "administrator")):
            s.add(UserAccount(username=u, display_name=u.title(), role=role, auth_source="local",
                              password_hash=pw_hash))
    store = empty_store()
    for i in range(3):
        add_asset(store, f"a{i}", f"SRV-{i}", asset_type="server" if i == 0 else "workstation",
                  criticality="critical" if i == 0 else None)
        store.install(f"a{i}", dataset.W("Google Chrome", "123.0.6312.86", "Google LLC"))
    store.install("a1", dataset.W("Microsoft Teams", "1.6.00.4472", "Microsoft Corporation"))
    run_sync(store)
    factory = BundleFactory(tmp_path)
    recs = [synthetic_cve("CVE-2026-7001", vendor="google", product="chrome", end_excl="124.0", score=9.6,
                          last_modified="2026-09-02T00:00:00.000"),
            synthetic_cve("CVE-2026-7002", vendor="microsoft", product="teams", end_excl="1.7", score=7.1,
                          last_modified="2026-09-02T00:00:00.000")]
    imp = import_bundle(factory.make(recs, bundle_type="baseline",
                                     kev=kev_catalog("2026.09.02", [kev_entry("CVE-2026-7001", "Google", "Chromium")])),
                        factory, monkeypatch)
    assert imp.status == "completed"
    from app.main import app
    with TestClient(app) as client:
        yield {"client": client, "factory": factory, "monkeypatch": monkeypatch}


def login(client: TestClient, username: str) -> dict:
    r = client.post("/api/auth/login", json={"username": username, "password": PASSWORD})
    assert r.status_code == 200, r.text
    return {"X-CSRF-Token": r.json()["csrf_token"]}


def test_auth_csrf_and_rbac(env):
    c = env["client"]
    assert c.get("/api/dashboard").status_code == 401
    assert c.get("/api/auth/config").json()["mode"] == "ldap"
    assert c.post("/api/auth/dev-login", json={"username": "viewer"}).status_code in (404, 405)
    assert c.post("/api/auth/login", json={"username": "viewer", "password": "wrong password!"}).status_code == 401
    h = login(c, "viewer")
    me = c.get("/api/auth/me").json()
    assert me["role"] == "read_only" and "mapping.review" not in me["permissions"]
    obs = c.get("/api/mapping/queue").json()["items"][0]
    assert c.post(f"/api/mapping/items/{obs['id']}/reject", json={}, headers=h).status_code == 403   # RBAC
    login(c, "analyst")
    assert c.post(f"/api/mapping/items/{obs['id']}/notes", json={"notes": "x"}).status_code == 403   # no CSRF header


def test_ldap_login_role_from_config_and_local_break_glass(env, monkeypatch):
    from app.auth import ldap
    from app.config import settings
    monkeypatch.setattr(settings.cfg.auth, "ldap", settings.cfg.auth.ldap.model_copy(
        update={"user_roles": {"Jane.Doe": "administrator"}, "group_roles": {"Aegis Analysts": "security_analyst"}}))
    directory = {"jane.doe": ["domain users"], "bob": ["aegis analysts", "domain users"], "eve": ["domain users"]}
    monkeypatch.setattr(ldap, "authenticate", lambda u, p: ldap.DirectoryUser(u.lower(), u.title(), None, directory[u.lower()])
                        if p == "ad-pass" and u.lower() in directory else None)
    c = env["client"]
    assert c.post("/api/auth/login", json={"username": "jane.doe", "password": "nope"}).status_code == 401
    assert c.post("/api/auth/login", json={"username": "Jane.Doe", "password": "ad-pass"}).status_code == 200
    assert c.get("/api/auth/me").json()["role"] == "administrator"           # user_roles wins over groups
    assert c.post("/api/auth/login", json={"username": "bob", "password": "ad-pass"}).status_code == 200
    assert c.get("/api/auth/me").json()["role"] == "security_analyst"        # group mapping
    assert c.post("/api/auth/login", json={"username": "eve", "password": "ad-pass"}).status_code == 403   # no role
    login(c, "root")                                                          # local account still works (break-glass)
    assert c.get("/api/auth/me").json()["role"] == "administrator"


def test_no_login_mode_opens_as_builtin_administrator(env, monkeypatch):
    from app.config import settings
    monkeypatch.setattr(settings.cfg.auth, "ldap", settings.cfg.auth.ldap.model_copy(update={"enabled": False}))
    c = env["client"]
    assert c.get("/api/auth/config").json()["mode"] == "none"
    me = c.get("/api/auth/me").json()
    assert me["username"] == "admin" and me["role"] == "administrator"
    assert c.get("/api/dashboard").status_code == 200
    assert c.post("/api/auth/login", json={"username": "root", "password": PASSWORD}).status_code == 403
    assert c.get("/api/exposures", headers={"Authorization": "Bearer pgvm_wrong"}).status_code == 401   # tokens still checked


def test_dashboard_and_exposures(env):
    c = env["client"]
    login(c, "analyst")
    d = c.get("/api/dashboard").json()
    assert d["counts"]["open"] == 1 and d["counts"]["kev_vulnerabilities"] == 1
    assert d["latest_bundle"]["bundle_type"] == "baseline"
    assert any(a["key"] == "kev" for a in d["actions"]) and any(a["key"] == "mapping" for a in d["actions"])
    lst = c.get("/api/exposures", params={"kev": "true", "sort": "-risk"}).json()
    assert lst["total"] == 1 and lst["items"][0]["cve_id"] == "CVE-2026-7001"
    assert lst["items"][0]["assets"] == 3 and lst["items"][0]["servers"] == 1
    assert lst["facets"]["band"]
    assert c.get("/api/exposures", params={"sort": "nonsense"}).status_code == 400
    x = c.get(f"/api/exposures/{lst['items'][0]['id']}").json()
    assert x["evidence"]["matched"][0]["range"] == "< 124.0" and x["risk"]["explanation"]
    assets = c.get(f"/api/exposures/{x['id']}/assets").json()
    assert assets["total"] == 3 and assets["items"][0]["criticality"] == "critical"
    csv = c.get("/api/exposures/export")
    assert csv.status_code == 200 and "CVE-2026-7001" in csv.text


def test_vulnerability_detail_timeline_provenance(env):
    c = env["client"]
    login(c, "analyst")
    v = c.get("/api/vulnerabilities/CVE-2026-7001").json()
    assert v["kev"] and v["exposures"][0]["assets"] == 3
    assert any("CISA Known Exploited" in w for w in v["why_it_matters"])
    assert v["fixed_versions"] == ["124.0"]
    t = c.get("/api/vulnerabilities/CVE-2026-7001/timeline").json()
    kinds = {e["kind"] for e in t["events"]}
    assert {"nvd_published", "kev_added", "exposure_detected"} <= kinds
    p = c.get("/api/vulnerabilities/CVE-2026-7001/provenance").json()
    assert p["revisions"][0]["raw_available"] and p["revisions"][0]["bundle_id"]
    raw = c.get("/api/vulnerabilities/CVE-2026-7001/revisions/1/raw").json()
    assert raw["cve"]["id"] == "CVE-2026-7001"
    assert c.get("/api/vulnerabilities/CVE-1999-0000").status_code == 404
    unexposed = c.get("/api/vulnerabilities", params={"exposed": "false"}).json()
    assert {i["cve_id"] for i in unexposed["items"]} == {"CVE-2026-7002"}


def test_mapping_review_approval_creates_exposure(env):
    c = env["client"]
    h = login(c, "analyst")
    q = c.get("/api/mapping/queue").json()
    teams = next(i for i in q["items"] if i["name"] == "Microsoft Teams")
    item = c.get(f"/api/mapping/items/{teams['id']}").json()
    assert item["candidates"][0]["cpe"].startswith("cpe:2.3:a:microsoft:teams")
    assert item["preview"]["applicable"]["confirmed"] == 1           # approving would expose CVE-2026-7002
    r = c.post(f"/api/mapping/items/{teams['id']}/approve", headers=h,
               json={"cpe": item["proposal"]["cpe"], "vendor": "Microsoft", "product": "Teams",
                     "version": "1.6.00.4472", "notes": "verified"})
    assert r.status_code == 200, r.text
    assert c.get("/api/exposures", params={"q": "CVE-2026-7002"}).json()["total"] == 1
    hist = c.get(f"/api/mapping/items/{teams['id']}").json()["history"]
    assert hist[0]["action"] == "approve" and hist[0]["actor"] == "analyst"
    audit = c.get("/api/admin/audit", params={"action": "mapping."}).json()
    assert audit["total"] >= 1


def test_mapping_rule_with_invalid_regex_rejected(env):
    c = env["client"]
    h = login(c, "analyst")
    r = c.post("/api/mapping/rules", headers=h, json={"name_pattern": "([", "cpe": "a:microsoft:teams"})
    assert r.status_code == 400 and "regular expression" in r.json()["detail"]


def test_remediation_and_exception_segregation(env):
    c = env["client"]
    h = login(c, "analyst")
    xid = c.get("/api/exposures").json()["items"][0]["id"]
    t = c.post("/api/remediation/tasks", headers=h, json={"exposure_id": xid, "owner": "analyst",
                                                          "due_date": (date.today() + timedelta(days=7)).isoformat()})
    assert t.status_code == 200, t.text
    task = c.get(f"/api/remediation/tasks/{t.json()['id']}").json()
    assert task["cve_id"] == "CVE-2026-7001" and "124.0" in task["recommended_fix"] and task["progress"] == 0.0
    e = c.post("/api/remediation/exceptions", headers=h, json={
        "exposure_id": xid, "justification": "Change freeze", "expires_at": (date.today() + timedelta(days=30)).isoformat(),
        "approver": "approver"})
    assert e.status_code == 200, e.text
    eid = e.json()["id"]
    assert c.post(f"/api/remediation/exceptions/{eid}/decision", headers=h,
                  json={"approve": True}).status_code == 403            # analyst lacks exceptions.approve
    h2 = login(c, "approver")
    r = c.post(f"/api/remediation/exceptions/{eid}/decision", headers=h2, json={"approve": True, "note": "ok"})
    assert r.status_code == 200, r.text
    x = c.get(f"/api/exposures/{xid}").json()
    assert x["exception_state"] == "active"
    assert c.post("/api/remediation/exceptions", headers=h2, json={
        "exposure_id": xid, "justification": "x", "expires_at": (date.today() + timedelta(days=5)).isoformat()}
    ).status_code == 403                                                  # approvers cannot request
    h = login(c, "analyst")
    too_long = c.post("/api/remediation/exceptions", headers=h, json={
        "exposure_id": xid, "justification": "x", "expires_at": (date.today() + timedelta(days=500)).isoformat()})
    assert too_long.status_code == 400


def test_upload_import_and_rollback(env):
    c = env["client"]
    h = login(c, "root")
    f = env["factory"]
    delta = f.make([synthetic_cve("CVE-2026-7001", vendor="google", product="chrome", end_excl="123.0", score=9.6,
                                  last_modified="2026-09-05T00:00:00.000")])     # narrows: 123.0.6312.86 no longer affected
    with delta.open("rb") as fh:
        r = c.post("/api/bundles/upload", headers=h, files={"file": (delta.name, fh, "application/octet-stream")})
    assert r.status_code == 200, r.text
    from app.bundles.importer import run_import
    run_import(JobContext(r.json()["job_id"], "test", 1), {"import_id": r.json()["import_id"]})
    imp = c.get(f"/api/bundles/imports/{r.json()['import_id']}").json()
    assert imp["status"] == "completed" and imp["signature_detail"]["status"] == "valid"
    assert all(st["status"] == "done" for st in imp["stages"]) and imp["rollback"]["allowed"]
    assert c.get("/api/exposures").json()["total"] == 0                   # resolved by the narrowed range
    rb = c.post(f"/api/bundles/{imp['bundle_id']}/rollback", headers=h, json={"reason": "test rollback"})
    assert rb.status_code == 200, rb.text
    assert rb.json()["restore_previous_revision"] == 1
    assert c.get("/api/exposures").json()["total"] == 1                   # previous applicability restored
    again = c.post(f"/api/bundles/{imp['bundle_id']}/rollback", headers=h, json={"reason": "twice"})
    assert again.status_code == 400
    assert c.get("/api/bundles/completeness").json()["state"] == "complete"
    logs = c.get(f"/api/bundles/imports/{imp['id']}/log").json()
    assert any("merged done" in e["message"] for e in logs)


def test_upload_rejects_non_7z(env):
    c = env["client"]
    h = login(c, "root")
    r = c.post("/api/bundles/upload", headers=h, files={"file": ("evil.exe", b"MZ", "application/octet-stream")})
    assert r.status_code == 400


def test_reports_generation_and_download(env):
    c = env["client"]
    h = login(c, "analyst")
    assert len(c.get("/api/reports/templates").json()) == 8
    for fmt in ("pdf", "csv", "xlsx"):
        run = c.post("/api/reports/generate", headers=h, json={"template": "executive_summary", "format": fmt}).json()
        from app.reports.jobs import generate
        generate(JobContext(0, "test", 1), {"run_id": run["run_id"]})
        d = c.get(f"/api/reports/runs/{run['run_id']}/download")
        assert d.status_code == 200 and len(d.content) > 500, fmt
    a = c.get("/api/reports/analytics", params={"days": 30}).json()
    assert a["kpis"]["open"] == 1 and len(a["time_to_remediate"]) == 4


def test_admin_risk_model_and_service_account(env):
    c = env["client"]
    h = login(c, "root")
    rm = c.get("/api/admin/risk-model").json()
    weights = dict(rm["active"]["weights"], kev=0)
    prev = c.post("/api/admin/risk-model/preview", headers=h, json={"weights": weights}).json()
    assert "bands_after" in prev
    bad = c.post("/api/admin/risk-model", headers=h, json={"weights": {"cvss": 0, "kev": 0, "epss": 0,
                                                                       "asset_context": 0}})
    assert bad.status_code == 400
    saved = c.post("/api/admin/risk-model", headers=h, json={"weights": weights, "notes": "no KEV weight"}).json()
    assert saved["version"] == 2
    with session_scope() as s:
        assert s.scalar(select(Job).where(Job.kind == "risk_recalculate")) is not None
    sa = c.post("/api/admin/service-accounts", headers=h, json={"name": "automation", "permissions": ["exposures.view"]})
    token = sa.json()["token"]
    c.cookies.clear()
    r = c.get("/api/exposures", headers={"Authorization": f"Bearer {token}"})
    assert r.status_code == 200
    assert c.get("/api/admin/users", headers={"Authorization": f"Bearer {token}"}).status_code == 403
    assert c.get("/api/exposures", headers={"Authorization": "Bearer pgvm_wrong"}).status_code == 401


def test_health_endpoints(env):
    c = env["client"]
    assert c.get("/api/health").json()["status"] == "ok"
    login(c, "root")
    deps = c.get("/api/health/dependencies").json()
    keys = {d["key"] for d in deps["items"]}
    assert {"database", "worker", "seven_zip", "trust_store", "storage", "smtp"} <= keys
    assert next(d for d in deps["items"] if d["key"] == "database")["status"] == "ok"
    info = c.get("/api/system/info").json()
    assert info["version"] and "mode" not in info


def test_search(env):
    c = env["client"]
    login(c, "viewer")
    r = c.get("/api/search", params={"q": "CVE-2026-70"}).json()
    assert len(r["vulnerabilities"]) == 2
    assert c.get("/api/search", params={"q": "SRV"}).json()["assets"]
