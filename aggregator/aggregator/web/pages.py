"""Operator UI pages (Jinja2, server-rendered). Every mutating POST checks the session CSRF token
and only enqueues a job: the worker does the actual work."""
from __future__ import annotations

import json
import secrets
import time
import uuid
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, Form, HTTPException, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.templating import Jinja2Templates
from jinja2 import pass_context
from markupsafe import Markup
from jinja2 import pass_context
from markupsafe import Markup
from sqlalchemy import func, select, text

from .. import __version__, archive, providers, scheduler
from ..bundles import current_baseline, mark_transferred, pending_transfer, readiness
from ..config import Settings
from ..db import Database
from ..health import check_dependencies
from ..jobs import JobQueue
from ..models import Bundle, Job, NvdCve, ProviderState, Snapshot, SyncRun, WorkerHeartbeat
from ..signing import fingerprint, load_private_key, public_key_b64
from ..sync import recent_runs
from . import auth
from .i18n import lang_of, theme_of, translator

templates = Jinja2Templates(directory=str(Path(__file__).parent / "templates"))


# ---- template filters ---------------------------------------------------------------------------
def fmt_dt(value: datetime | None) -> Markup | str:
    # <bdi> keeps "2026-10-08 06:00:00Z" intact inside right-to-left (Arabic) text.
    return Markup("<bdi>%s</bdi>") % value.astimezone(timezone.utc).strftime("%Y-%m-%d %H:%M:%SZ") if value else "-"


@pass_context
def fmt_ago(ctx, value: datetime | None) -> str:
    _ = ctx.get("_") or (lambda t, **k: t.format(**k) if k else t)
    if not value:
        return _("never")
    secs = (datetime.now(timezone.utc) - value).total_seconds()
    future = secs < 0
    secs = abs(secs)
    for unit, size in (("d", 86400), ("h", 3600), ("min", 60)):
        if secs >= size:
            amount = f"{int(secs // size)} {_(unit)}"
            break
    else:
        amount = f"{int(secs)} {_('s')}"
    return _("in {x}", x=amount) if future else _("{x} ago", x=amount)


def fmt_size(n: int | None) -> str:
    if n is None:
        return "-"
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024 or unit == "GB":
            return f"{n:.0f} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return str(n)


templates.env.filters.update(dt=fmt_dt, ago=fmt_ago, size=fmt_size)
templates.env.globals["version"] = __version__


# ---- view data ----------------------------------------------------------------------------------
def provider_health(state: ProviderState | None, interval_minutes: int, now: datetime) -> tuple[str, str]:
    if state is None or state.last_success_at is None:
        return ("error", "failing") if state and state.consecutive_failures else ("unknown", "never synced")
    if state.consecutive_failures or state.validation_status == "invalid":
        return "error", "failing"
    if (now - state.last_success_at).total_seconds() > 3 * interval_minutes * 60:
        return "warn", "stale"
    return "ok", "healthy"


def provider_cards(db: Database) -> list[dict]:
    now = datetime.now(timezone.utc)
    cards = []
    with db.session() as s:
        for name in providers.enabled(db.settings):
            conf = getattr(db.settings.cfg.providers, name)
            state = s.get(ProviderState, name)
            last_run = s.scalars(select(SyncRun).where(SyncRun.provider == name).order_by(SyncRun.id.desc()).limit(1)).first()
            if name == "nvd":
                records = s.execute(select(func.count()).select_from(NvdCve)).scalar()
            else:
                snap = s.scalars(select(Snapshot).where(Snapshot.provider == name, Snapshot.file_present)
                                 .order_by(Snapshot.fetched_at.desc()).limit(1)).first()
                records = snap.records if snap else 0
            health, health_text = provider_health(state, conf.schedule.every_minutes, now)
            cards.append({"name": name, "conf": conf, "state": state, "last_run": last_run, "records": records,
                          "health": health, "health_text": health_text,
                          "coverage": providers.REGISTRY[name].coverage,
                          "next_sync": scheduler.next_run(conf.schedule, now)})
    return cards


def signing_info(settings: Settings) -> dict:
    try:
        pub = public_key_b64(load_private_key(settings.secret(settings.cfg.signing.private_key_env)))
        return {"ok": True, "key_id": settings.cfg.signing.key_id, "public_key": pub, "fingerprint": fingerprint(pub)}
    except Exception as exc:
        return {"ok": False, "key_id": settings.cfg.signing.key_id, "error": str(exc)}


def tr(request: Request):
    return translator(lang_of(request))


def worker_heartbeat_age(db: Database) -> float | None:
    """Seconds since the freshest worker heartbeat, on the database clock (host and DB clocks can differ)."""
    with db.engine.connect() as c:
        age = c.execute(text("SELECT extract(epoch FROM now() - max(heartbeat_at)) FROM workers")).scalar()
    # NULL when no worker ever beat; clamp a negative age (DB clock stepped back) to 0.
    return None if age is None else max(float(age), 0.0)


def snapshot_lookup(settings: Settings, db: Database, ids: set[str]) -> tuple[set[str], dict[str, str]]:
    """KEV membership and EPSS scores for a few CVE ids, read from the latest stored snapshots."""
    kev_ids: set[str] = set()
    epss: dict[str, str] = {}
    if not ids:
        return kev_ids, epss
    with db.session() as s:
        snaps = {p: s.scalars(select(Snapshot).where(Snapshot.provider == p, Snapshot.file_present)
                              .order_by(Snapshot.fetched_at.desc()).limit(1)).first() for p in ("kev", "epss")}
    if snaps["kev"]:
        path = settings.snapshot_dir / "kev" / snaps["kev"].file_name
        if path.exists():
            data = json.loads(path.read_text(encoding="utf-8-sig"))
            kev_ids = {v["cveID"] for v in data["vulnerabilities"]} & ids
    if snaps["epss"]:
        path = settings.snapshot_dir / "epss" / snaps["epss"].file_name
        if path.exists():
            # ponytail: linear scan of ~400k lines per search; index EPSS in the DB if searches get frequent
            with path.open(encoding="utf-8") as fh:
                for line in fh:
                    cve, _, rest = line.partition(",")
                    if cve in ids:
                        epss[cve] = rest.split(",")[0]
    return kev_ids, epss


def parse_uuid(value: str) -> uuid.UUID:
    try:
        return uuid.UUID(value)
    except ValueError:
        raise HTTPException(404, "not found") from None


def back(url: str, notice: str = "", error: str = "") -> RedirectResponse:
    q = f"?notice={quote(notice)}" if notice else (f"?error={quote(error)}" if error else "")
    return RedirectResponse(url + q, status_code=303)


def register(app: FastAPI, db: Database, settings: Settings) -> None:
    queue = JobQueue(db.engine, settings.cfg.jobs)

    def shell_status() -> dict:
        """Counters for the left side panel."""
        with db.session() as s:
            pending = s.execute(select(func.count()).select_from(Bundle).where(
                Bundle.status == "dispatched", Bundle.transferred_at.is_(None))).scalar()
            failed = s.execute(select(func.count()).select_from(Job).where(Job.status == "failed")).scalar()
        age = worker_heartbeat_age(db)
        return {"pending": pending, "failed_jobs": failed,
                "worker_ok": age is not None and age <= settings.cfg.worker.stale_after_seconds}

    def render(request: Request, name: str, **ctx) -> HTMLResponse:
        sess = request.state.session
        lang = lang_of(request)
        ctx.setdefault("query", "")
        ctx.update(_=translator(lang), lang=lang, theme=theme_of(request), shell=shell_status() if sess else None)
        ctx.update(request=request, session=sess, csrf=sess.csrf_token if sess else "",
                   form_id=uuid.uuid4().hex, notice=request.query_params.get("notice", "")[:300],
                   error=request.query_params.get("error", "")[:300], auth_enabled=settings.cfg.auth.enabled,
                   producer_id=settings.cfg.producer.id, app_env=settings.app_env)
        return templates.TemplateResponse(request, name, ctx)

    def check_csrf(request: Request, token: str) -> str:
        sess = request.state.session
        if sess is None or not secrets.compare_digest(token or "", sess.csrf_token):
            raise HTTPException(403, "invalid CSRF token - reload the page and try again")
        return sess.username

    def form_key(form_id: str) -> str:
        if not (len(form_id) == 32 and all(c in "0123456789abcdef" for c in form_id)):
            raise HTTPException(400, "invalid form id")
        return form_id

    # ---- auth -----------------------------------------------------------------------------------
    @app.get("/login", response_class=HTMLResponse)
    def login_page(request: Request):
        if not settings.cfg.auth.enabled:
            return RedirectResponse("/", status_code=303)
        return render(request, "login.html")

    @app.post("/login")
    def login(request: Request, username: str = Form(..., max_length=64), password: str = Form(..., max_length=256)):
        if not settings.cfg.auth.enabled:
            return RedirectResponse("/", status_code=303)
        try:
            user = auth.check_credentials(db, username, password)
        except auth.DirectoryUnavailable:
            return back("/login", error=tr(request)("The directory (Active Directory) is not reachable; try again later"))
        if user is None:
            time.sleep(1)  # slows down guessing
            return back("/login", error=tr(request)("Invalid user name or password"))
        token, _ = auth.create_session(db, user)
        response = RedirectResponse("/", status_code=303)
        auth.set_session_cookie(response, token, settings)
        return response

    @app.post("/logout")
    def logout(request: Request, csrf_token: str = Form("")):
        check_csrf(request, csrf_token)
        auth.drop_session(db, request.cookies.get(auth.COOKIE))
        response = RedirectResponse("/login" if settings.cfg.auth.enabled else "/", status_code=303)
        response.delete_cookie(auth.COOKIE, path="/")
        return response

    # ---- overview -------------------------------------------------------------------------------
    @app.get("/", response_class=HTMLResponse)
    def overview(request: Request):
        with db.session() as s:
            base = current_baseline(s, settings.cfg.producer.id)
            latest_delta = s.scalars(select(Bundle).where(Bundle.bundle_type == "delta", Bundle.status.in_(("dispatched", "superseded")))
                                     .order_by(Bundle.sequence.desc()).limit(1)).first()
            pending = pending_transfer(s, settings.cfg.producer.id)
            failed_jobs = list(s.scalars(select(Job).where(Job.status == "failed").order_by(Job.id.desc()).limit(5)))
            failed_bundles = list(s.scalars(select(Bundle).where(Bundle.status == "failed").order_by(Bundle.created_at.desc()).limit(3)))
            workers = list(s.scalars(select(WorkerHeartbeat).order_by(WorkerHeartbeat.heartbeat_at.desc())))
            db_now = s.execute(select(func.now())).scalar()  # liveness on the DB clock
        now = datetime.now(timezone.utc)
        return render(request, "overview.html", cards=provider_cards(db), baseline=base, latest_delta=latest_delta,
                      pending=pending, failed_jobs=failed_jobs, failed_bundles=failed_bundles, ready=readiness(db),
                      jobs=queue.counts(), workers=workers, db_now=db_now,
                      stale_after=settings.cfg.worker.stale_after_seconds,
                      next_delta=scheduler.next_run(settings.cfg.bundles.delta_schedule, now))

    # ---- providers ------------------------------------------------------------------------------
    @app.get("/providers", response_class=HTMLResponse)
    def providers_page(request: Request):
        with db.session() as s:
            runs = recent_runs(s, None, 30)
        return render(request, "providers.html", cards=provider_cards(db), runs=runs)

    @app.get("/providers/{name}", response_class=HTMLResponse)
    def provider_page(request: Request, name: str):
        if name not in providers.enabled(settings):
            raise HTTPException(404, "unknown provider")
        card = next(c for c in provider_cards(db) if c["name"] == name)
        with db.session() as s:
            runs = recent_runs(s, name, 50)
            snaps = list(s.scalars(select(Snapshot).where(Snapshot.provider == name).order_by(Snapshot.fetched_at.desc()).limit(20)))
            jobs = list(s.scalars(select(Job).where(Job.kind == "sync", Job.payload["provider"].astext == name)
                                  .order_by(Job.id.desc()).limit(10)))
        return render(request, "provider.html", card=card, runs=runs, snapshots=snaps, jobs=jobs)

    @app.post("/providers/{name}/sync")
    def provider_sync(request: Request, name: str, csrf_token: str = Form(""), form_id: str = Form(""),
                      mode: str = Form("auto")):
        user = check_csrf(request, csrf_token)
        if name not in providers.enabled(settings) or mode not in ("auto", "baseline", "reconcile"):
            raise HTTPException(400, "invalid provider or mode")
        job_id, created = queue.enqueue("sync", {"provider": name, "mode": mode}, f"ui:sync:{name}:{form_key(form_id)}",
                                        priority=40, requested_by=user)
        _ = tr(request)
        return back(f"/providers/{name}", notice=_("Sync job #{id} queued", id=job_id) if created
                    else _("Job #{id} already queued", id=job_id))

    # ---- bundles --------------------------------------------------------------------------------
    @app.get("/bundles", response_class=HTMLResponse)
    def bundles_page(request: Request):
        with db.session() as s:
            rows = list(s.scalars(select(Bundle).order_by(Bundle.created_at.desc()).limit(200)))
            pending = pending_transfer(s, settings.cfg.producer.id)
            active = list(s.scalars(select(Job).where(Job.kind == "bundle", Job.status.in_(("queued", "running")))))
        dispatched = [b.sequence for b in rows if b.status in ("dispatched", "superseded")]
        return render(request, "bundles.html", bundles=rows, pending=pending, active_jobs=active,
                      dispatched_sequences=sorted(dispatched, reverse=True))

    @app.get("/bundles/{bundle_id}", response_class=HTMLResponse)
    def bundle_page(request: Request, bundle_id: str):
        with db.session() as s:
            b = s.get(Bundle, parse_uuid(bundle_id))
        if b is None:
            raise HTTPException(404, "bundle not found")
        pretty = json.dumps(json.loads(b.manifest), indent=2, ensure_ascii=False) if b.manifest else ""
        return render(request, "bundle.html", b=b, manifest=pretty)

    @app.post("/bundles/generate")
    def bundle_generate(request: Request, csrf_token: str = Form(""), form_id: str = Form(""),
                        bundle_type: str = Form(...), from_sequence: str = Form(""), from_timestamp: str = Form(""),
                        reason: str = Form("", max_length=2000), force: str = Form("")):
        user = check_csrf(request, csrf_token)
        _ = tr(request)
        payload: dict = {"type": bundle_type}
        if bundle_type == "recovery":
            if not reason.strip():
                return back("/bundles", error=_("A recovery delta needs a reason"))
            payload["reason"] = reason.strip()
            if from_sequence.strip():
                if not from_sequence.strip().isdigit():
                    return back("/bundles", error=_("From sequence must be a number"))
                payload["from_sequence"] = int(from_sequence)
            elif from_timestamp.strip():
                try:
                    ts = datetime.fromisoformat(from_timestamp.strip().replace("Z", "+00:00"))
                except ValueError:
                    return back("/bundles", error=_("From timestamp must be ISO-8601, e.g. 2026-10-01T06:00:00Z"))
                payload["from_timestamp"] = (ts if ts.tzinfo else ts.replace(tzinfo=timezone.utc)).isoformat()
            else:
                return back("/bundles", error=_("Give a from sequence or a from timestamp"))
        elif bundle_type == "delta":
            payload["force"] = force == "1"
        elif bundle_type != "baseline":
            raise HTTPException(400, "invalid bundle type")
        job_id, created = queue.enqueue("bundle", payload, f"ui:bundle:{form_key(form_id)}", priority=30,
                                        requested_by=user)
        return back("/bundles", notice=_("{kind} job #{id} queued", kind=_(bundle_type), id=job_id) if created
                    else _("Job #{id} already queued", id=job_id))

    @app.post("/bundles/{bundle_id}/transferred")
    def bundle_transferred(request: Request, bundle_id: str, csrf_token: str = Form("")):
        user = check_csrf(request, csrf_token)
        _ = tr(request)
        if not mark_transferred(db, parse_uuid(bundle_id), user):
            return back("/bundles", error=_("Bundle is not dispatched or already marked transferred"))
        return back("/bundles", notice=_("Marked as transferred"))

    # ---- jobs -----------------------------------------------------------------------------------
    @app.get("/jobs", response_class=HTMLResponse)
    def jobs_page(request: Request, status: str = ""):
        with db.session() as s:
            q = select(Job).order_by(Job.id.desc()).limit(200)
            if status in ("queued", "running", "succeeded", "failed"):
                q = q.where(Job.status == status)
            rows = list(s.scalars(q))
            workers = list(s.scalars(select(WorkerHeartbeat).order_by(WorkerHeartbeat.heartbeat_at.desc())))
            db_now = s.execute(select(func.now())).scalar()
        return render(request, "jobs.html", jobs=rows, counts=queue.counts(), status=status, workers=workers,
                      db_now=db_now, stale_after=settings.cfg.worker.stale_after_seconds)

    @app.post("/jobs/{job_id}/retry")
    def job_retry(request: Request, job_id: int, csrf_token: str = Form("")):
        check_csrf(request, csrf_token)
        _ = tr(request)
        if queue.retry(job_id):
            return back("/jobs", notice=_("Job #{id} requeued", id=job_id))
        return back("/jobs", error=_("Only failed jobs can be retried"))

    # ---- system health --------------------------------------------------------------------------
    @app.get("/health", response_class=HTMLResponse)
    def health_page(request: Request):
        return render(request, "health.html", health=check_dependencies(db))

    # ---- search ---------------------------------------------------------------------------------
    @app.get("/search", response_class=HTMLResponse)
    def search_page(request: Request, q: str = ""):
        q = q.strip()[:64]
        if len(q) < 3:
            return render(request, "search.html", query=q, too_short=True)
        like = "%" + q.replace("%", "").replace("_", "") + "%"
        number = int(q) if q.isdigit() else -1
        with db.session() as s:
            cves = list(s.scalars(select(NvdCve).where(NvdCve.cve_id.ilike(like)).order_by(NvdCve.cve_id).limit(50)))
            bundles = list(s.scalars(select(Bundle).where(Bundle.file_name.ilike(like) | (Bundle.sequence == number))
                                     .order_by(Bundle.created_at.desc()).limit(20)))
            jobs = list(s.scalars(select(Job).where((Job.id == number) | Job.kind.ilike(like))
                                  .order_by(Job.id.desc()).limit(20)))
        kev_ids, epss = snapshot_lookup(settings, db, {c.cve_id for c in cves})
        return render(request, "search.html", query=q, too_short=False, cves=cves, bundles=bundles, jobs=jobs,
                      kev_ids=kev_ids, epss=epss)

    # ---- settings -------------------------------------------------------------------------------
    @app.get("/settings", response_class=HTMLResponse)
    def settings_page(request: Request):
        try:
            exe = archive.find_seven_zip(settings.cfg.archive.seven_zip)
            seven = {"path": exe, "version": archive.SevenZip(exe).version()}
        except Exception as exc:
            seven = {"path": None, "version": str(exc)}
        c = settings.cfg
        env_names = [c.database.password_env, c.signing.private_key_env, c.providers.nvd.api_key_env,
                     c.archive.password_env]
        secrets_present = {n: bool(settings.secret(n)) for n in env_names}
        return render(request, "settings.html", config=json.dumps(settings.public_view(), indent=2),
                      signing=signing_info(settings), seven=seven, secrets_present=secrets_present,
                      files=settings.config_files_loaded,
                      paths={"data": settings.data_dir, "dispatch": settings.dispatch_dir, "work": settings.work_dir})
