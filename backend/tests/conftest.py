"""
Test environment. Integration tests run against a real PostgreSQL database `<dev db>_test` in the
central PostgreSQL server (config/config.yaml `database`; the dev role needs CREATEDB), migrated with Alembic once per session and
truncated before each test. Unit tests in tests/unit need no database.
"""
from __future__ import annotations

import os
from pathlib import Path

import pytest

from app.config import settings

TEST_DB = f"{settings.database.name}_test"
settings.cfg.database.host = os.environ.get("TEST_DB_HOST", "127.0.0.1")   # config.yaml names the compose service


def _base_url(dbname: str) -> str:
    from urllib.parse import quote
    db = settings.database
    return (f"postgresql+psycopg://{quote(db.user, safe='')}:{quote(settings.secret(db.password_env), safe='')}"
            f"@{db.host}:{db.port}/{dbname}")


@pytest.fixture(scope="session")
def database():
    from sqlalchemy import create_engine, text
    admin = create_engine(_base_url(settings.database.name), isolation_level="AUTOCOMMIT")
    try:
        with admin.connect() as conn:
            conn.execute(text(f'DROP DATABASE IF EXISTS "{TEST_DB}" WITH (FORCE)'))
            conn.execute(text(f'CREATE DATABASE "{TEST_DB}"'))
    except Exception as exc:                          # pragma: no cover - environment problem
        pytest.skip(f"PostgreSQL not reachable for integration tests ({exc}); check config/config.yaml database and DB_PASSWORD in .env")
    finally:
        admin.dispose()
    url = _base_url(TEST_DB)
    from app import db
    db.reset_engine(url)
    from alembic import command
    from alembic.config import Config
    cfg = Config(str(Path(__file__).resolve().parents[1] / "alembic.ini"))
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "alembic"))
    command.upgrade(cfg, "head")
    yield url
    db.reset_engine()


@pytest.fixture()
def db(database, tmp_path, monkeypatch):
    """Clean database + isolated bundle directories for one test."""
    from sqlalchemy import text
    from app import db as dbmod
    with dbmod.engine().begin() as conn:
        tables = conn.execute(text("SELECT tablename FROM pg_tables WHERE schemaname = 'public' "
                                   "AND tablename <> 'alembic_version'")).scalars().all()
        conn.execute(text("TRUNCATE " + ", ".join(f'"{t}"' for t in tables) + " RESTART IDENTITY CASCADE"))
    b = settings.cfg.bundles
    for name in ("intake_dir", "work_dir", "archive_dir", "quarantine_dir"):
        d = tmp_path / name
        d.mkdir()
        monkeypatch.setattr(b, name, str(d))
    monkeypatch.setattr(settings.cfg.app, "data_dir", str(tmp_path / "data"))
    yield dbmod


def pytest_collection_modifyitems(items):
    os.environ.setdefault("PGVM_TESTING", "1")
