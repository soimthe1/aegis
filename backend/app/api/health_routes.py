"""Liveness, readiness, dependency health, system information, freshness."""
from __future__ import annotations

import platform
import sys

from fastapi import APIRouter, Depends
from fastapi.responses import JSONResponse

from app import health
from app.auth.core import Principal, current_principal, require
from app.config import settings
from app.db import ping, session_scope
from app.freshness import freshness

router = APIRouter(prefix="/api", tags=["health"])


@router.get("/health")
def liveness():
    """Process is up (no dependencies). For container health checks."""
    return {"status": "ok", "service": "aegis-manager"}


@router.get("/ready")
def readiness():
    """Ready to serve: database reachable and migrated, worker alive."""
    db = health._timed(health._postgres)
    worker = health._timed(health._workers)
    ready = db["status"] == "ok"
    body = {"ready": ready, "database": db, "worker": worker}
    return JSONResponse(body, status_code=200 if ready else 503)


@router.get("/health/dependencies")
def dependencies(_: Principal = Depends(require("admin.view"))):
    items = health.dependencies()
    return {"overall": health.overall(items), "items": items}


@router.get("/freshness")
def data_freshness(_: Principal = Depends(current_principal)):
    with session_scope() as s:
        return freshness(s)


@router.get("/system/info")
def system_info(_: Principal = Depends(require("admin.view"))):
    from app.main import VERSION
    with session_scope() as s:
        f = freshness(s)
    return {"product": "Aegis Vulnerability Intelligence", "project": "aegis",
            "version": VERSION, "environment": settings.app.environment_label,
            "app_env": settings.app_env, "python": sys.version.split()[0], "platform": platform.platform(),
            "config_files": settings.config_files_loaded, "database_ok": ping(),
            "bundle_data_as_of": f["intelligence"]["bundle_created_at"],
            "inventory_as_of": f["inventory"]["last_success_at"]}
