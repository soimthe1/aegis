"""Alembic environment: the URL comes from the application settings (or the caller's attributes)."""
from alembic import context
from sqlalchemy import create_engine

from aggregator.models import Base

config = context.config


def _url() -> str:
    url = config.attributes.get("url")
    if url:
        return url
    from aggregator.config import Settings

    return Settings.load().database_url()


def run_migrations_online() -> None:
    engine = create_engine(_url())
    with engine.connect() as connection:
        context.configure(connection=connection, target_metadata=Base.metadata, compare_type=True)
        with context.begin_transaction():
            context.run_migrations()
    engine.dispose()


run_migrations_online()
