"""
System health: every dependency with a status the UI shows as a coloured light.

  ok        green   working
  degraded  amber   working with a problem (stale, slow, warnings)
  down      red     not working
  disabled  grey    not configured / switched off on purpose

Remote checks (AI endpoints, mail/syslog) are cached for 60 s so the page cannot hammer them.
"""
from __future__ import annotations

import shutil
import socket
import subprocess
import threading
import time
from datetime import datetime, timezone
from pathlib import Path

from sqlalchemy import text

from app import ai_providers
from app.config import settings
from app.db import session_scope

_cache: dict[str, tuple[float, dict]] = {}
_lock = threading.Lock()
TTL = 60


def _cached(key: str, fn) -> dict:
    with _lock:
        hit = _cache.get(key)
        if hit and time.monotonic() - hit[0] < TTL:
            return {**hit[1], "cached": True}
    value = fn()
    with _lock:
        _cache[key] = (time.monotonic(), value)
    return value


def _timed(fn) -> dict:
    t = time.perf_counter()
    try:
        out = fn()
    except Exception as exc:                          # every check reports instead of raising
        out = {"status": "down", "detail": f"{type(exc).__name__}: {exc}"[:300]}
    out.setdefault("latency_ms", round((time.perf_counter() - t) * 1000, 1))
    out["checked_at"] = datetime.now(timezone.utc).isoformat()
    return out


def _postgres() -> dict:
    from alembic.config import Config
    from alembic.script import ScriptDirectory
    with session_scope() as s:
        version = s.scalar(text("SHOW server_version"))
        current = s.scalar(text("SELECT version_num FROM alembic_version"))
        size = s.scalar(text("SELECT pg_size_pretty(pg_database_size(current_database()))"))
    cfg = Config()
    cfg.set_main_option("script_location", str(Path(__file__).resolve().parents[1] / "alembic"))
    head = ScriptDirectory.from_config(cfg).get_current_head()
    if current != head:
        return {"status": "down", "detail": f"database migration required: at {current}, code expects {head}",
                "version": version}
    return {"status": "ok", "detail": f"PostgreSQL {version}, schema {current}, size {size}", "version": version}


def _workers() -> dict:
    with session_scope() as s:
        rows = s.execute(text("""SELECT worker_id, hostname, beat_at, current_job_id, is_scheduler,
                                        extract(epoch FROM now() - beat_at) AS age FROM worker_heartbeat""")).mappings().all()
    limit = settings.worker.heartbeat_seconds * 3
    alive = [r for r in rows if r["age"] <= limit]
    # Workers that stopped within the last hour are listed (marked stopped) so a crash is visible; older
    # rows from killed workers are noise (maintenance purges them after 24 h).
    shown = sorted((r for r in rows if r["age"] <= 3600), key=lambda r: r["age"])
    workers = [{"worker_id": r["worker_id"], "hostname": r["hostname"], "age_seconds": max(round(r["age"]), 0),
                "state": "alive" if r["age"] <= limit else "stopped", "current_job_id": r["current_job_id"],
                "scheduler": bool(r["is_scheduler"]) and r["age"] <= limit} for r in shown]
    if not alive:
        return {"status": "down", "detail": "no worker heartbeat: imports, syncs and scheduled work are not running",
                "workers": workers}
    if not any(r["is_scheduler"] for r in alive):
        return {"status": "degraded", "detail": f"{len(alive)} worker(s) alive but none holds the scheduler lock",
                "workers": workers}
    return {"status": "ok", "detail": f"{len(alive)} worker(s) alive, scheduler active", "workers": workers}


def _queue() -> dict:
    with session_scope() as s:
        r = s.execute(text("""SELECT count(*) FILTER (WHERE status = 'queued') AS queued,
                                     count(*) FILTER (WHERE status = 'running') AS running,
                                     count(*) FILTER (WHERE status = 'failed' AND finished_at > now() - interval '24 hours') AS failed_24h,
                                     max(extract(epoch FROM now() - run_after)) FILTER (WHERE status = 'queued') AS oldest
                              FROM job""")).mappings().one()
    oldest = round(r["oldest"] or 0)
    status = "degraded" if r["failed_24h"] or oldest > 1800 else "ok"
    return {"status": status, "detail": f"{r['queued']} queued, {r['running']} running, {r['failed_24h']} failed in 24 h"
            + (f", oldest waiting {oldest // 60} min" if oldest > 60 else ""), **{k: r[k] for k in ("queued", "running", "failed_24h")}}


def _seven_zip() -> dict:
    from app.bundles.archive import find_tool
    tool = find_tool(settings.bundles.seven_zip, settings.project_root)
    proc = subprocess.run([tool], capture_output=True, timeout=20, stdin=subprocess.DEVNULL)
    banner = next((ln for ln in proc.stdout.decode(errors="replace").splitlines() if "7-Zip" in ln), "").strip()
    return {"status": "ok" if banner else "degraded", "detail": banner or f"{tool} gave no banner", "path": tool}


def _trust() -> dict:
    from app.bundles.trust import load_trust_store
    keys = load_trust_store(settings.path(settings.bundles.trust_store))
    active = [k for k in keys.values() if k.status == "active"]
    if not active:
        return {"status": "down", "detail": "no active signing key: no bundle can be imported", "keys": len(keys)}
    return {"status": "ok", "detail": f"{len(active)} active, {len(keys) - len(active)} retired/revoked key(s)",
            "keys": len(keys)}


def _dirs() -> dict:
    b = settings.bundles
    items = []
    worst = "ok"
    for label, value in (("intake", b.intake_dir), ("work", b.work_dir), ("archive", b.archive_dir),
                         ("quarantine", b.quarantine_dir), ("reports", settings.reports.output_dir)):
        p = settings.path(value)
        try:
            p.mkdir(parents=True, exist_ok=True)
            probe = p / ".write-test"
            probe.write_text("x")
            probe.unlink()
            free = shutil.disk_usage(p).free
            state = "ok" if free > 10 * 1024 ** 3 else "degraded"
            items.append({"name": label, "path": str(p), "writable": True, "free_gb": round(free / 1024 ** 3, 1),
                          "status": state})
        except OSError as exc:
            state = "down"
            items.append({"name": label, "path": str(p), "writable": False, "status": "down", "detail": str(exc)})
        worst = max(worst, state, key=["ok", "degraded", "down"].index)
    low = [i["name"] for i in items if i["status"] == "degraded"]
    detail = "all writable" + (f"; less than 10 GB free for {', '.join(low)}" if low else "")
    if worst == "down":
        detail = "not writable: " + ", ".join(i["name"] for i in items if i["status"] == "down")
    return {"status": worst, "detail": detail, "directories": items}


def _ai(name: str) -> dict:
    try:
        cfg = ai_providers.profile(name)
    except ai_providers.AIError as exc:
        return {"status": "down", "detail": str(exc)}
    base = {"provider": cfg["provider"], "base_url": cfg["base_url"], "model": cfg["model"] or None}
    if not cfg["enabled"]:
        return {"status": "disabled", "detail": "profile disabled (enabled: false)", **base}

    def probe():
        r = ai_providers.check(name)
        if r.get("ok"):
            return {"status": "ok", "detail": f"{cfg['provider']} reachable" + (f", model {cfg['model']} available"
                                                                               if cfg["model"] else ""), **base}
        if r.get("model_available") is False:
            return {"status": "degraded", "detail": f"reachable but model {cfg['model']} is not installed", **base}
        return {"status": "down", "detail": r.get("error") or "unreachable", **base}
    return _cached(f"ai:{name}", lambda: _timed(probe))


def _tcp(name: str, host: str, port: int, udp: bool = False) -> dict:
    def probe():
        if udp:
            socket.getaddrinfo(host, port)               # UDP has no handshake: resolvability is all we can test
            return {"status": "ok", "detail": f"{host}:{port}/udp resolvable"}
        with socket.create_connection((host, port), timeout=5):
            return {"status": "ok", "detail": f"{host}:{port} accepts connections"}
    return _cached(f"tcp:{name}", lambda: _timed(probe))


def dependencies() -> list[dict]:
    a = settings.alerts
    deps = [
        ("database", "PostgreSQL", "Core", _postgres),
        ("worker", "Background worker & scheduler", "Core", _workers),
        ("queue", "Job queue", "Core", _queue),
        ("seven_zip", "7-Zip (bundle archives)", "Bundles", _seven_zip),
        ("trust_store", "Bundle signing trust store", "Bundles", _trust),
        ("storage", "Data directories", "Bundles", _dirs),
    ]
    out = []
    for key, label, group, fn in deps:
        if key == "seven_zip":
            res = _cached("seven_zip", lambda: _timed(_seven_zip))
        else:
            res = _timed(fn)
        out.append({"key": key, "name": label, "group": group, **res})
    for name in sorted(settings.ai):
        res = _ai(name)
        out.append({"key": f"ai.{name}", "name": f"AI profile '{name}'", "group": "AI (optional)", **res})
    for key, label, enabled, fn in (
            ("smtp", "SMTP mail relay", a.smtp.enabled, lambda: _tcp("smtp", a.smtp.host, a.smtp.port)),
            ("syslog", "Syslog", a.syslog.enabled, lambda: _tcp("syslog", a.syslog.host, a.syslog.port, udp=True)),
            ("webhook", "Alert webhook", a.webhook.enabled and bool(a.webhook.url), lambda: _webhook())):
        res = fn() if enabled else {"status": "disabled", "detail": "not configured"}
        out.append({"key": key, "name": label, "group": "Delivery", **res})
    return out


def _webhook() -> dict:
    from urllib.parse import urlparse
    u = urlparse(settings.alerts.webhook.url)
    return _tcp("webhook", u.hostname or "", u.port or (443 if u.scheme == "https" else 80))


def overall(items: list[dict]) -> str:
    states = {i["status"] for i in items if i["status"] != "disabled"}
    core_down = any(i["status"] == "down" and i["group"] in ("Core", "Bundles") for i in items)
    if core_down:
        return "down"
    return "degraded" if states & {"down", "degraded"} else "ok"
