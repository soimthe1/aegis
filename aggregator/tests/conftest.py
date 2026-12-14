"""Shared fixtures. Database tests use the `aggregator_test` database on the central PostgreSQL
server from config/config.yaml (dev: 127.0.0.1:5432, role `aggregator` with CREATEDB); they are
skipped if it is not reachable."""
from __future__ import annotations

import copy
import os
import shutil
from pathlib import Path

import psycopg
import pytest
from sqlalchemy import text

from aggregator.config import CONFIG_DIR, REPO_ROOT, Settings, load_config_dict
from aggregator.db import Database, upgrade_to_head
from aggregator.signing import keygen

FIXTURES = REPO_ROOT / "tests" / "fixtures"
TEST_DB = "aggregator_test"
TABLES = ["nvd_cve", "snapshots", "sync_runs", "provider_state", "bundles", "producer_sequences", "jobs",
          "workers", "web_sessions"]


def base_config() -> dict:
    data, _ = load_config_dict(CONFIG_DIR, "dev")
    data["database"]["host"] = os.environ.get("TEST_DB_HOST", "127.0.0.1")   # config.yaml names the compose service
    return data


def make_settings(tmp_path: Path, mutate=None) -> Settings:
    """Dev config with test paths: database aggregator_test, data under tmp_path, fixture mode."""
    data = copy.deepcopy(base_config())
    data["database"]["name"] = TEST_DB
    data["paths"] = {"data_dir": str(tmp_path / "data"), "dispatch_dir": str(tmp_path / "dispatch"),
                     "work_dir": str(tmp_path / "data" / "work"), "log_file": ""}
    fx = tmp_path / "fixtures"
    if not fx.exists():
        shutil.copytree(FIXTURES, fx)
    data["providers"]["nvd"].update(mode="fixture", fixture_path=str(fx / "nvd"))
    data["providers"]["kev"].update(mode="fixture", fixture_path=str(fx / "kev" / "known_exploited_vulnerabilities.json"))
    data["providers"]["epss"].update(mode="fixture", fixture_path=str(fx / "epss" / "epss_scores-current.csv"))
    data["auth"]["ldap"]["enabled"] = False
    data["signing"]["key_id"] = "agg-test-2026-01"
    if mutate:
        mutate(data)
    return Settings(data, app_env="dev", files=["test"])


@pytest.fixture(scope="session")
def signing_keypair():
    seed, entry = keygen("agg-test-2026-01", demo=True)
    old = os.environ.get("BUNDLE_SIGNING_KEY")
    os.environ["BUNDLE_SIGNING_KEY"] = seed
    yield seed, entry["public_key"]
    if old is None:
        os.environ.pop("BUNDLE_SIGNING_KEY", None)
    else:
        os.environ["BUNDLE_SIGNING_KEY"] = old


@pytest.fixture(scope="session")
def test_database(tmp_path_factory):
    """Create aggregator_test (fresh schema) once per session."""
    settings = make_settings(tmp_path_factory.mktemp("cfg"))
    db_conf = settings.cfg.database
    try:
        with psycopg.connect(host=db_conf.host, port=db_conf.port, user=db_conf.user, dbname="postgres",
                             password=settings.secret(db_conf.password_env), autocommit=True, connect_timeout=3) as c:
            if not c.execute("SELECT 1 FROM pg_database WHERE datname = %s", (TEST_DB,)).fetchone():
                c.execute(f'CREATE DATABASE "{TEST_DB}"')
    except psycopg.OperationalError as exc:
        pytest.skip(f"central postgres not reachable on {db_conf.host}:{db_conf.port} ({exc}); run .\\scripts\\dev.ps1 test")
    url = settings.database_url(TEST_DB)
    db = Database(settings)
    with db.engine.begin() as c:
        c.execute(text("DROP SCHEMA public CASCADE; CREATE SCHEMA public"))
    db.dispose()
    upgrade_to_head(url)
    return url


@pytest.fixture
def settings(tmp_path):
    return make_settings(tmp_path)


@pytest.fixture
def db(test_database, settings, signing_keypair):
    database = Database(settings)
    with database.engine.begin() as c:
        c.execute(text(f"TRUNCATE {', '.join(TABLES)} RESTART IDENTITY CASCADE"))
    yield database
    database.dispose()


@pytest.fixture
def seven_zip():
    from aggregator.archive import ArchiveError, find_seven_zip

    try:
        return find_seven_zip("auto")
    except ArchiveError as exc:
        pytest.skip(str(exc))
