"""Dependency checks for the System Health page and /api/health/dependencies.

Status per check: ok (green), degraded (amber: reachable but limited, low disk, fixture mode),
disabled (amber: switched off in config), down (red). Source endpoint checks are cached for
ENDPOINT_TTL seconds so the page never hammers NVD / CISA / FIRST.
"""
from __future__ import annotations

import shutil
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone

import httpx
from sqlalchemy import text

from . import archive, providers
from .db import Database, current_revision, head_revision
from .http import USER_AGENT
from .signing import fingerprint, load_private_key, public_key_b64

ENDPOINT_TTL = 60
GIB = 1 << 30
_cache: dict[str, tuple[float, dict]] = {}
_cache_lock = threading.Lock()


def _now() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _check(name: str, group: str, fn) -> dict:
    start = time.perf_counter()
    try:
        status, detail = fn()
    except Exception as exc:  # a failing check is a result, not an error
        status, detail = "down", f"{type(exc).__name__}: {exc}"[:300]
    return {"name": name, "group": group, "status": status, "detail": detail,
            "latency_ms": round((time.perf_counter() - start) * 1000, 1), "checked_at": _now()}


def _postgres(db: Database):
    with db.engine.connect() as c:
        version = c.execute(text("SHOW server_version")).scalar()
        rev, head = current_revision(c), head_revision()
    if rev != head:
        return "degraded", f"PostgreSQL {version}; migration {rev} (head {head})"
    return "ok", f"PostgreSQL {version}; migrations at head {head}"


def _worker(db: Database):
    with db.engine.connect() as c:
        row = c.execute(text("""SELECT count(*) AS n, extract(epoch FROM now() - max(heartbeat_at)) AS age
                                FROM workers""")).first()
    if not row.n:
        return "down", "no worker has reported a heartbeat"
    limit = db.settings.cfg.worker.stale_after_seconds
    if max(row.age, 0) > limit:
        return "down", f"last heartbeat {row.age:.0f} s ago (limit {limit} s)"
    return "ok", f"{row.n} worker(s); last heartbeat {row.age:.0f} s ago"


def _scheduler(db: Database):
    if not db.settings.cfg.worker.scheduler_enabled:
        return "disabled", "worker.scheduler_enabled is false"
    limit = db.settings.cfg.worker.stale_after_seconds
    with db.engine.connect() as c:
        row = c.execute(text("""SELECT id, greatest(0, extract(epoch FROM now() - heartbeat_at)) AS age FROM workers
                                WHERE is_scheduler ORDER BY heartbeat_at DESC LIMIT 1""")).first()
    if row is None:
        return "down", "no worker holds the scheduler lock"
    if row.age > limit:
        return "down", f"scheduler {row.id} silent for {row.age:.0f} s"
    return "ok", f"lock held by {row.id}"


def _endpoint(settings, name: str):
    conf = getattr(settings.cfg.providers, name)
    if not conf.enabled:
        return "disabled", "provider disabled in config"
    url = getattr(conf, "base_url", None) or conf.url
    if conf.mode == "fixture":
        path = settings.path(conf.fixture_path)
        return "degraded", f"fixture mode ({path}{'' if path.exists() else ' MISSING'}); {url} not used"
    with _cache_lock:
        hit = _cache.get(url)
    if hit and time.monotonic() - hit[0] < ENDPOINT_TTL:
        return hit[1]["status"], hit[1]["detail"] + " (cached)"
    headers = {"User-Agent": USER_AGENT}
    with httpx.Client(timeout=10, follow_redirects=True, headers=headers) as client:
        if name == "nvd":
            key = settings.secret(conf.api_key_env)
            r = client.get(url, params={"resultsPerPage": 1, "startIndex": 0}, headers={"apiKey": key} if key else None)
        else:
            r = client.head(url)
    if r.status_code < 400:
        result = ("ok", f"HTTP {r.status_code} from {r.url.host}")
    elif r.status_code in (403, 429, 503):
        result = ("degraded", f"HTTP {r.status_code} (reachable, rate-limited or busy)")
    else:
        result = ("down", f"HTTP {r.status_code}")
    with _cache_lock:
        _cache[url] = (time.monotonic(), {"status": result[0], "detail": result[1]})
    return result


def _seven_zip(settings):
    exe = archive.find_seven_zip(settings.cfg.archive.seven_zip)
    return "ok", f"{exe} - {archive.SevenZip(exe).version()}"


def _signing(settings):
    key = load_private_key(settings.secret(settings.cfg.signing.private_key_env))
    return "ok", f"key_id {settings.cfg.signing.key_id}; public key SHA-256 {fingerprint(public_key_b64(key))}"


def _directory(path):
    if not path.exists():
        return "down", f"{path} does not exist"
    probe = path / f".probe-{uuid.uuid4().hex}"
    probe.write_bytes(b"")
    probe.unlink()
    free = shutil.disk_usage(path).free
    detail = f"{path}; writable; {free / GIB:.1f} GiB free"
    if free < GIB // 5:
        return "down", detail
    return ("degraded" if free < 2 * GIB else "ok"), detail


def check_dependencies(db: Database) -> dict:
    s = db.settings
    for d in (s.data_dir, s.dispatch_dir, s.work_dir):
        d.mkdir(parents=True, exist_ok=True)
    jobs = [("PostgreSQL", "core", lambda: _postgres(db)),
            ("Worker heartbeat", "core", lambda: _worker(db)),
            ("Scheduler", "core", lambda: _scheduler(db))]
    jobs += [(f"{n.upper()} source", "sources", (lambda n=n: _endpoint(s, n))) for n in providers.REGISTRY]
    jobs += [("7-Zip", "bundles", lambda: _seven_zip(s)), ("Signing key", "bundles", lambda: _signing(s)),
             ("Data directory", "storage", lambda: _directory(s.data_dir)),
             ("Dispatch directory", "storage", lambda: _directory(s.dispatch_dir)),
             ("Work directory", "storage", lambda: _directory(s.work_dir))]
    with ThreadPoolExecutor(max_workers=len(jobs)) as pool:  # source checks run in parallel
        checks = list(pool.map(lambda j: _check(*j), jobs))
    states = {c["status"] for c in checks}
    overall = "down" if "down" in states else ("degraded" if states & {"degraded", "disabled"} else "ok")
    return {"status": overall, "checked_at": _now(), "checks": checks}
