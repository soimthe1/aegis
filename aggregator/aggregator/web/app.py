"""FastAPI application: JSON health/ready/metrics endpoints plus the server-rendered operator UI."""
from __future__ import annotations

import logging
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func, select, text
from starlette.concurrency import run_in_threadpool

from .. import __version__, providers
from ..config import Settings
from ..db import Database, current_revision, head_revision
from ..health import check_dependencies
from ..jobs import JobQueue
from ..logs import request_id
from ..models import Bundle, ProviderState
from . import auth, pages
from .pages import worker_heartbeat_age

log = logging.getLogger(__name__)
HERE = Path(__file__).parent
RID_RE = re.compile(r"^[A-Za-z0-9._-]{1,64}$")
PUBLIC_PATHS = ("/api/", "/static/", "/login")


def metrics(db: Database) -> dict:
    now = datetime.now(timezone.utc)
    out: dict = {"providers": {}, "generated_at": now.isoformat()}
    with db.session() as s:
        for name in providers.enabled(db.settings):
            st = s.get(ProviderState, name)
            out["providers"][name] = {
                "freshness_seconds": (now - st.last_success_at).total_seconds() if st and st.last_success_at else None,
                "consecutive_failures": st.consecutive_failures if st else 0,
                "total_failures": st.total_failures if st else 0,
                "validation_status": st.validation_status if st else "unknown",
                "cursor": st.cursor.isoformat() if st and st.cursor else None,
                "dataset_version": st.dataset_version if st else None,
            }
        last = s.scalars(select(Bundle).where(Bundle.dispatched_at.is_not(None))
                         .order_by(Bundle.dispatched_at.desc()).limit(1)).first()
        failed_bundles = s.execute(select(func.count()).select_from(Bundle).where(Bundle.status == "failed")).scalar()
        pending = s.execute(select(func.count()).select_from(Bundle).where(
            Bundle.status == "dispatched", Bundle.transferred_at.is_(None))).scalar()
    jobs = JobQueue(db.engine, db.settings.cfg.jobs).counts()
    out.update({
        "last_bundle_age_seconds": (now - last.dispatched_at).total_seconds() if last else None,
        "last_bundle_sequence": last.sequence if last else None,
        "bundles_pending_transfer": pending,
        "bundles_failed": failed_bundles,
        "queue_depth": jobs["queued"], "jobs_running": jobs["running"], "jobs_failed": jobs["failed"],
        "worker_heartbeat_age_seconds": worker_heartbeat_age(db),
    })
    return out


def create_app(settings: Settings, db: Database | None = None) -> FastAPI:
    db = db or Database(settings)
    app = FastAPI(title="Aegis Feed Gateway", version=__version__, docs_url=None, redoc_url=None, openapi_url=None)
    app.state.db = db
    app.state.settings = settings
    app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")

    @app.middleware("http")
    async def request_context(request: Request, call_next):
        rid = request.headers.get("X-Request-ID", "")
        rid = rid if RID_RE.match(rid) else uuid.uuid4().hex[:16]
        token = request_id.set(rid)
        new_cookie = None
        try:
            request.state.session = None
            path = request.url.path
            if not path.startswith(("/api/", "/static/")):
                sess = await run_in_threadpool(auth.load_session, db, request.cookies.get(auth.COOKIE))
                if sess is None and not settings.cfg.auth.enabled:
                    # No login (auth.ldap.enabled false): an automatic session still carries the CSRF token.
                    new_cookie, sess = await run_in_threadpool(auth.create_session, db, "admin")
                if sess is None and not path.startswith(PUBLIC_PATHS):
                    return RedirectResponse("/login", status_code=303)
                request.state.session = sess
            response = await call_next(request)
        except Exception:
            log.exception("request failed", extra={"path": request.url.path})
            response = JSONResponse({"detail": "internal error", "request_id": rid}, status_code=500)
        finally:
            request_id.reset(token)
        response.headers["X-Request-ID"] = rid
        response.headers["X-Content-Type-Options"] = "nosniff"
        response.headers["X-Frame-Options"] = "DENY"
        response.headers["Referrer-Policy"] = "same-origin"
        response.headers["Content-Security-Policy"] = "default-src 'self'; img-src 'self' data:; frame-ancestors 'none'"
        if not request.url.path.startswith("/static/"):
            response.headers["Cache-Control"] = "no-store"
        if new_cookie:
            auth.set_session_cookie(response, new_cookie, settings)
        return response

    @app.get("/api/health")
    def health():
        return {"status": "ok", "version": __version__, "app_env": settings.app_env,
                "config_files_loaded": settings.config_files_loaded}

    @app.get("/api/ready")
    def ready():
        checks: dict = {}
        try:
            with db.engine.connect() as c:
                c.execute(text("SELECT 1"))
                rev, head = current_revision(c), head_revision()
            checks["database"] = {"ok": True}
            checks["migrations"] = {"ok": rev == head, "current": rev, "head": head}
        except Exception as exc:
            checks["database"] = {"ok": False, "error": type(exc).__name__}
            checks["migrations"] = {"ok": False}
        try:
            age = worker_heartbeat_age(db) if checks["database"]["ok"] else None
        except Exception:
            age = None
        limit = settings.cfg.worker.stale_after_seconds
        checks["worker"] = {"ok": age is not None and age <= limit, "heartbeat_age_seconds": age, "limit_seconds": limit}
        ok = all(c["ok"] for c in checks.values())
        return JSONResponse({"status": "ready" if ok else "not ready", "checks": checks}, status_code=200 if ok else 503)

    @app.get("/api/health/dependencies")
    def api_dependencies():
        return check_dependencies(db)

    @app.get("/api/metrics")
    def api_metrics():
        return metrics(db)

    pages.register(app, db, settings)
    return app

