"""Web UI/API (TestClient) and configuration loader rules."""
import copy
import re

import pytest
import yaml
from fastapi.testclient import TestClient
from sqlalchemy import text

from aggregator.config import ConfigError, Settings, load_config_dict
from aggregator.web.app import create_app

from .conftest import base_config, make_settings


def client_for(db, settings=None):
    return TestClient(create_app(settings or db.settings, db))


def csrf_and_form(html: str) -> dict:
    return {"csrf_token": re.search(r'name="csrf_token" value="([^"]+)"', html).group(1),
            "form_id": re.search(r'name="form_id" value="([0-9a-f]{32})"', html).group(1)}


def test_health_ready_metrics(db):
    c = client_for(db)
    r = c.get("/api/health")
    assert r.status_code == 200 and r.json()["status"] == "ok" and r.headers["X-Request-ID"]
    r = c.get("/api/ready")
    assert r.status_code == 503 and r.json()["checks"]["migrations"]["ok"] and not r.json()["checks"]["worker"]["ok"]
    with db.engine.begin() as conn:
        conn.execute(text("INSERT INTO workers (id, hostname, pid, is_scheduler) VALUES ('w', 'h', 1, true)"))
    assert c.get("/api/ready").status_code == 200
    m = c.get("/api/metrics").json()
    assert set(m["providers"]) == {"nvd", "kev", "epss"} and m["queue_depth"] == 0
    assert c.get("/api/health", headers={"X-Request-ID": "abc-123"}).headers["X-Request-ID"] == "abc-123"


def test_pages_render_and_post_requires_csrf(db):
    c = client_for(db)
    for path in ("/", "/providers", "/providers/nvd", "/bundles", "/jobs", "/settings", "/health", "/search?q=CVE-2021"):
        r = c.get(path)
        assert r.status_code == 200, path
        assert "Aegis Feed Gateway" in r.text and "MD5" not in r.text and "SHA-1" not in r.text
    assert c.get("/providers/nope").status_code == 404
    assert c.get("/bundles/not-a-uuid").status_code == 404
    html = c.get("/providers/kev").text
    fields = csrf_and_form(html)
    assert c.post("/providers/kev/sync", data={"mode": "auto", "form_id": fields["form_id"]}).status_code == 403
    assert c.post("/providers/kev/sync", data={**fields, "csrf_token": "wrong"}).status_code == 403
    r = c.post("/providers/kev/sync", data={**fields, "mode": "auto"}, follow_redirects=False)
    assert r.status_code == 303 and "queued" in r.headers["location"]
    r = c.post("/providers/kev/sync", data={**fields, "mode": "auto"}, follow_redirects=False)  # double submit
    assert "already" in r.headers["location"]
    with db.engine.connect() as conn:
        assert conn.execute(text("SELECT count(*) FROM jobs")).scalar() == 1
    assert c.post("/providers/kev/sync", data={**csrf_and_form(html), "mode": "drop"}).status_code == 400
    # recovery form validation
    f = csrf_and_form(c.get("/bundles").text)
    r = c.post("/bundles/generate", data={**f, "bundle_type": "recovery", "from_sequence": "1", "reason": ""}, follow_redirects=False)
    assert "error=" in r.headers["location"]
    r = c.post("/bundles/generate", data={**f, "bundle_type": "recovery", "from_timestamp": "2026-10-01T06:00:00Z",
                                          "reason": "gap"}, follow_redirects=False)
    assert "queued" in r.headers["location"]
    page = c.get("/settings").text
    assert "agg-test-2026-01" in page and "Fingerprint" in page
    assert db.settings.secret("BUNDLE_SIGNING_KEY") not in page  # secrets never rendered


def test_language_theme_and_dependencies(db, seven_zip):
    c = client_for(db)
    c.cookies.update({"lang": "ar", "theme": "dark"})
    page = c.get("/").text
    assert 'dir="rtl"' in page and 'lang="ar"' in page and 'data-theme="dark"' in page
    assert "نظرة عامة" in page and "Overview</span>" not in page
    c.cookies.update({"lang": "xx", "theme": "neon"})
    page = c.get("/").text  # unknown values fall back
    assert 'dir="ltr"' in page and 'data-theme="light"' in page
    deps = c.get("/api/health/dependencies").json()
    names = {x["name"]: x for x in deps["checks"]}
    assert set(names) >= {"PostgreSQL", "Worker heartbeat", "Scheduler", "NVD source", "KEV source", "EPSS source",
                          "7-Zip", "Signing key", "Data directory", "Dispatch directory", "Work directory"}
    assert names["PostgreSQL"]["status"] == "ok" and names["Signing key"]["status"] == "ok"
    assert names["NVD source"]["status"] == "degraded"  # fixture mode: no network call
    assert names["Worker heartbeat"]["status"] == "down" and deps["status"] == "down"
    assert all("latency_ms" in x and x["checked_at"].endswith("Z") for x in deps["checks"])
    assert db.settings.secret("BUNDLE_SIGNING_KEY") not in c.get("/health").text


def test_security_headers_and_cookie(db):
    c = client_for(db)
    r = c.get("/")
    assert r.headers["X-Frame-Options"] == "DENY" and "default-src 'self'" in r.headers["Content-Security-Policy"]
    cookie = r.headers["set-cookie"].lower()
    assert "httponly" in cookie and "samesite=strict" in cookie


def test_login_when_ldap_enabled(db, tmp_path, monkeypatch):
    from aggregator.web import auth
    settings = make_settings(tmp_path, lambda d: d["auth"]["ldap"].update(
        enabled=True, server_uri="ldaps://dc.test:636", domain="test", base_dn="DC=test"))
    monkeypatch.setattr(auth, "check_credentials", lambda db, u, p: u.lower() if p == "ad-pass" else None)
    c = client_for(db, settings)
    r = c.get("/bundles", follow_redirects=False)
    assert r.status_code == 303 and r.headers["location"] == "/login"
    assert c.get("/api/health").status_code == 200  # API stays reachable for health checks
    r = c.post("/login", data={"username": "jane", "password": "wrong"}, follow_redirects=False)
    assert "error=" in r.headers["location"]
    r = c.post("/login", data={"username": "Jane", "password": "ad-pass"}, follow_redirects=False)
    assert r.status_code == 303 and "afg_session" in r.headers["set-cookie"]
    assert c.get("/bundles").status_code == 200
    fields = csrf_and_form(c.get("/").text)
    c.post("/logout", data={"csrf_token": fields["csrf_token"]})
    assert c.get("/bundles", follow_redirects=False).status_code == 303


def test_ldap_enabled_needs_server(tmp_path):
    with pytest.raises(ConfigError, match="auth.ldap.server_uri"):
        make_settings(tmp_path, lambda d: d["auth"]["ldap"].update(enabled=True))


@pytest.mark.parametrize("mutate, message", [
    (lambda d: d["database"].update(password="x"), "secrets belong in .env"),
    (lambda d: d["providers"]["nvd"].update(api_key="x"), "secrets belong in .env"),
    (lambda d: d.update(extra_section={}), "extra_section"),
    (lambda d: d["archive"].update(compression_level=12), "compression_level"),
    (lambda d: d["providers"]["nvd"].update(max_window_days=200), "max_window_days"),
    (lambda d: d["providers"]["kev"].update(fixture_path="", mode="fixture"), "fixture_path"),
])
def test_config_validation(mutate, message):
    data = copy.deepcopy(base_config())
    mutate(data)
    with pytest.raises(ConfigError, match=message):
        Settings(data)

