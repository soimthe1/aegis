"""Job kinds -> handler functions. Modules register handlers with @handler("kind")."""
from __future__ import annotations

import threading
from collections.abc import Callable
from dataclasses import dataclass, field

from app.db import session_scope
from app.jobs import queue

HANDLERS: dict[str, Callable] = {}


def handler(kind: str):
    def wrap(fn):
        HANDLERS[kind] = fn
        return fn
    return wrap


@dataclass
class JobContext:
    job_id: int
    worker_id: str
    attempt: int
    lease_lost: threading.Event = field(default_factory=threading.Event)

    def progress(self, **values) -> None:
        with session_scope() as s:
            queue.set_progress(s, self.job_id, values)


def load_handlers() -> None:
    """Import every module that registers handlers (kept explicit so nothing is registered by accident)."""
    from app.alerts import engine as _alerts  # noqa: F401
    from app.bundles import importer as _importer  # noqa: F401
    from app.exposures import maintenance as _maint  # noqa: F401
    from app.matching import jobs as _matching  # noqa: F401
    from app.reports import jobs as _reports  # noqa: F401
    from app.inventory import files as _inventory_files  # noqa: F401
