"""
API process: REST API under /api and the built UI (single-page app) from app.ui_dist_dir.

    uvicorn app.main:app --port 8031
"""
from __future__ import annotations

import logging
import time
import uuid
from contextlib import asynccontextmanager

from fastapi import FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import FileResponse, JSONResponse
from fastapi.staticfiles import StaticFiles

from app.api import (admin, assets, auth_routes, bundles, dashboard, exposures, health_routes, mapping, remediation,
                     reports, search, software, vulnerabilities)
from app.bootstrap import DemoDatabase, bootstrap
from app.config import settings
from app.logging_setup import request_id_var, setup_logging

setup_logging("api")
log = logging.getLogger("app.api")
VERSION = "1.0.0"


@asynccontextmanager
async def lifespan(app: FastAPI):
    try:
        bootstrap()
    except DemoDatabase as exc:
        log.critical(str(exc))
        raise
    except Exception:
        log.exception("bootstrap failed - is the database reachable and migrated (alembic upgrade head)?")
        raise
    log.info("api started", extra={"env": settings.app_env, "version": VERSION})
    yield


app = FastAPI(title="Aegis Vulnerability Intelligence", version=VERSION, lifespan=lifespan,
              docs_url="/api/docs", openapi_url="/api/openapi.json", redoc_url=None)

if settings.app.cors_origins:
    app.add_middleware(CORSMiddleware, allow_origins=settings.app.cors_origins, allow_credentials=True,
                       allow_methods=["*"], allow_headers=["*"])

SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Cross-Origin-Opener-Policy": "same-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    # everything is served by this application itself; no CDN, no external fonts
    "Content-Security-Policy": "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; "
                               "script-src 'self'; connect-src 'self'; font-src 'self' data:; frame-ancestors 'none'",
}


@app.middleware("http")
async def context(request: Request, call_next):
    rid = request.headers.get("x-request-id") or uuid.uuid4().hex[:16]
    token = request_id_var.set(rid)
    started = time.perf_counter()
    try:
        response = await call_next(request)
    except Exception:
        log.exception("unhandled error", extra={"path": request.url.path})
        response = JSONResponse({"detail": "internal error", "request_id": rid}, status_code=500)
    finally:
        request_id_var.reset(token)
    for k, v in SECURITY_HEADERS.items():
        response.headers.setdefault(k, v)
    response.headers["X-Request-Id"] = rid
    if request.url.path.startswith("/api/"):
        response.headers.setdefault("Cache-Control", "no-store")
        elapsed = round((time.perf_counter() - started) * 1000, 1)
        if response.status_code >= 500 or elapsed > 2000:
            log.warning("slow or failed request", extra={"path": request.url.path, "status": response.status_code,
                                                         "ms": elapsed, "request_id": rid})
    return response


for module in (health_routes, auth_routes, dashboard, exposures, vulnerabilities, assets, software, mapping, bundles,
               remediation, reports, admin, search):
    app.include_router(module.router)


@app.exception_handler(HTTPException)
async def http_error(request: Request, exc: HTTPException):
    return JSONResponse({"detail": exc.detail, "request_id": request_id_var.get() or None}, status_code=exc.status_code,
                        headers=getattr(exc, "headers", None))


# ---------------------------------------------------------------- the UI (production build)
UI_DIR = settings.path(settings.app.ui_dist_dir)
if (UI_DIR / "index.html").is_file():
    app.mount("/assets", StaticFiles(directory=UI_DIR / "assets"), name="ui-assets")

    @app.get("/{path:path}", include_in_schema=False)
    async def spa(path: str):
        if path.startswith("api/"):
            raise HTTPException(404, "not found")
        candidate = (UI_DIR / path).resolve()
        if path and candidate.is_file() and UI_DIR.resolve() in candidate.parents:
            return FileResponse(candidate)
        return FileResponse(UI_DIR / "index.html", headers={"Cache-Control": "no-cache"})
