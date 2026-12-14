"""Database engine and sessions. Everything that touches PostgreSQL gets its session from here."""
from __future__ import annotations

import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import date, datetime
from decimal import Decimal

from sqlalchemy import create_engine, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session, sessionmaker

from app.config import settings


def _json_default(value):
    if isinstance(value, (datetime, date)):
        return value.isoformat()
    if isinstance(value, Decimal):
        return float(value)
    if isinstance(value, (set, frozenset)):
        return sorted(value)
    raise TypeError(f"{type(value).__name__} is not JSON serialisable")


def json_dumps(value) -> str:
    """JSONB serialiser: dates as ISO strings, decimals as numbers."""
    return json.dumps(value, default=_json_default, ensure_ascii=False)


_engine: Engine | None = None
_factory: sessionmaker | None = None


def engine() -> Engine:
    global _engine, _factory
    if _engine is None:
        connect_args = {"application_name": "aegis-manager"}
        timeout = settings.database.statement_timeout_seconds
        if timeout:
            connect_args["options"] = f"-c statement_timeout={timeout * 1000}"
        _engine = create_engine(
            settings.database_url(),
            pool_size=settings.database.pool_size,
            max_overflow=settings.database.pool_size,
            pool_pre_ping=True,
            json_serializer=json_dumps,
            connect_args=connect_args,
        )
        _factory = sessionmaker(bind=_engine, expire_on_commit=False)
    return _engine


def reset_engine(url: str | None = None) -> None:
    """Tests: point the module at another database."""
    global _engine, _factory
    if _engine is not None:
        _engine.dispose()
    _engine = _factory = None
    if url:
        import os
        os.environ["PGVM_DATABASE_URL"] = url


def new_session() -> Session:
    engine()
    assert _factory is not None
    return _factory()


@contextmanager
def session_scope() -> Iterator[Session]:
    """Unit of work: commit on success, roll back on error."""
    session = new_session()
    try:
        yield session
        session.commit()
    except BaseException:
        session.rollback()
        raise
    finally:
        session.close()


def get_session() -> Iterator[Session]:
    """FastAPI dependency. Routes commit explicitly; anything uncommitted is rolled back."""
    session = new_session()
    try:
        yield session
    finally:
        session.rollback()
        session.close()


def ping() -> bool:
    with engine().connect() as conn:
        conn.execute(text("SELECT 1"))
    return True
