"""
Inventory synchronisation: apply one COMPLETE snapshot (today: a CSV file, see files.py).

Walk catalogue, assets, installations; upsert with the run id; then mark everything that was not listed
as not present (mark-and-sweep, never delete). Ends with identity resolution, asset counts and matching
stream B for the software versions whose membership or counts changed.

A source is any object with health(), catalog_pages(), asset_pages(), installation_pages() and close().
Table names (swip_sync_run, swip_* columns) are historical and kept to avoid a data migration.
"""
from __future__ import annotations

import logging
from datetime import date, datetime, timezone

from sqlalchemy import select, text
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.orm import Session

from app.config import settings
from app.db import session_scope
from app.jobs.registry import JobContext, handler
from app.models import (Asset, AssetService, Installation, SoftwareObservation, SwipSyncRun, SwipSyncState)
from app.software.identity import resolve_observations
from app.software.normalize import normalize_name, normalize_publisher

log = logging.getLogger("app.inventory.sync")


class InventoryError(RuntimeError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code, self.message = code, message
FULL_REMATCH_THRESHOLD = 5000


def _now() -> datetime:
    return datetime.now(timezone.utc)


def _ts(value) -> datetime | None:
    if not value:
        return None
    dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _date(value) -> date | None:
    try:
        return date.fromisoformat(str(value)[:10]) if value else None
    except ValueError:
        return None


def state(session: Session) -> SwipSyncState:
    st = session.get(SwipSyncState, 1)
    if st is None:
        st = SwipSyncState(id=1)
        session.add(st)
        session.flush()
    return st


# ---------------------------------------------------------------------------------------------
# upserts (idempotent)
# ---------------------------------------------------------------------------------------------
def upsert_software(s: Session, items: list[dict], run_id: int | None) -> set[int]:
    """Returns ids of observations that are new or whose identity-relevant fields changed."""
    if not items:
        return set()
    ids = [str(i["software_id"]) for i in items]
    existing = {o.swip_software_id: o for o in s.scalars(select(SoftwareObservation)
                                                         .where(SoftwareObservation.swip_software_id.in_(ids)))}
    touched: set[int] = set()
    for item in items:
        sid = str(item["software_id"])
        values = dict(raw_name=str(item.get("name") or "")[:2000], raw_version=item.get("version"),
                      publisher=item.get("publisher"), platform=(item.get("platform") or None),
                      source_type=(item.get("source_type") or None), attributes=item.get("attributes") or {})
        o = existing.get(sid)
        if o is None:
            o = SoftwareObservation(swip_software_id=sid, first_seen=_ts(item.get("first_seen")) or _now(),
                                    name_norm=normalize_name(values["raw_name"])[:255],
                                    publisher_norm=normalize_publisher(values["publisher"])[:255], **values)
            s.add(o)
            s.flush()
            touched.add(o.id)
        else:
            identity_changed = any(getattr(o, k) != values[k] for k in ("raw_name", "raw_version", "publisher",
                                                                        "platform", "source_type"))
            for k, v in values.items():
                setattr(o, k, v)
            if identity_changed:
                o.changed_at = _now()
                if o.resolution_status not in ("approved", "rejected", "ignored"):
                    o.resolution_status = "pending"
                touched.add(o.id)
            if not o.present:
                o.present, o.removed_at, o.changed_at = True, None, _now()
                touched.add(o.id)
        o.last_seen = _ts(item.get("last_seen")) or _now()
        if run_id:
            o.sync_run_id = run_id
    return touched


def upsert_assets(s: Session, items: list[dict], run_id: int | None) -> set[int]:
    """Returns ids of assets whose presence or risk-relevant context changed."""
    if not items:
        return set()
    ids = [str(i["asset_id"]) for i in items]
    existing = {a.swip_asset_id: a for a in s.scalars(select(Asset).where(Asset.swip_asset_id.in_(ids)))}
    changed: set[int] = set()
    for item in items:
        os_info = item.get("os") or {}
        atype = item.get("asset_type") if item.get("asset_type") in ("server", "workstation") else "unknown"
        crit = item.get("criticality") if item.get("criticality") in ("critical", "high", "medium", "low") else None
        values = dict(hostname=str(item.get("hostname") or item["asset_id"])[:255], fqdn=item.get("fqdn"),
                      asset_type=atype, os_name=os_info.get("name"), os_version=os_info.get("version"),
                      os_family=os_info.get("family"), ip_addresses=[str(x) for x in item.get("ip_addresses") or []],
                      environment=item.get("environment"), business_unit=item.get("business_unit"),
                      criticality=crit, owner=item.get("owner"), internet_facing=item.get("internet_facing"),
                      location=item.get("location"), swip_last_seen=_ts(item.get("last_seen")),
                      attributes={**{k: v for k, v in item.items() if k not in ("services",)},
                                  "services_reported": item.get("services") is not None})
        a = existing.get(str(item["asset_id"]))
        if a is None:
            a = Asset(swip_asset_id=str(item["asset_id"]), **values)
            s.add(a)
            s.flush()
            changed.add(a.id)
        else:
            if any(getattr(a, k) != values[k] for k in ("asset_type", "criticality", "environment",
                                                        "internet_facing")) or not a.present:
                changed.add(a.id)
            for k, v in values.items():
                setattr(a, k, v)
            a.present, a.removed_at = True, None
        a.synced_at = _now()
        if run_id:
            a.sync_run_id = run_id
        if "services" in item and item["services"] is not None:
            s.execute(text("DELETE FROM asset_service WHERE asset_id = :a"), {"a": a.id})
            seen = set()
            for svc in item["services"]:
                name = str(svc.get("name") or "")[:255]
                if not name or name in seen:
                    continue
                seen.add(name)
                s.add(AssetService(asset_id=a.id, name=name, display_name=svc.get("display_name"),
                                   state=svc.get("state"), start_mode=svc.get("start_mode")))
    return changed


def _id_maps(s: Session, software_ids: set[str], asset_ids: set[str]) -> tuple[dict, dict]:
    obs = dict(s.execute(select(SoftwareObservation.swip_software_id, SoftwareObservation.id)
                         .where(SoftwareObservation.swip_software_id.in_(software_ids))).all()) if software_ids else {}
    assets = dict(s.execute(select(Asset.swip_asset_id, Asset.id)
                            .where(Asset.swip_asset_id.in_(asset_ids))).all()) if asset_ids else {}
    return obs, assets


def upsert_installations(s: Session, items: list[dict], run_id: int | None) -> tuple[set[int], int]:
    """Returns (observation ids affected, number skipped because asset/software unknown)."""
    if not items:
        return set(), 0
    obs_map, asset_map = _id_maps(s, {str(i["software_id"]) for i in items}, {str(i["asset_id"]) for i in items})
    rows, skipped = [], 0
    for item in items:
        oid, aid = obs_map.get(str(item["software_id"])), asset_map.get(str(item["asset_id"]))
        if oid is None or aid is None:
            skipped += 1
            continue
        rows.append(dict(asset_id=aid, observation_id=oid, install_path=item.get("install_path"),
                         install_date=_date(item.get("install_date")),
                         first_seen=_ts(item.get("first_seen")) or _now(), last_seen=_ts(item.get("last_seen")) or _now(),
                         present=True, removed_at=None, sync_run_id=run_id))
    rows = list({(r["asset_id"], r["observation_id"]): r for r in rows}.values())   # one row per key per statement
    if not rows:
        return set(), skipped
    stmt = pg_insert(Installation).values(rows)
    stmt = stmt.on_conflict_do_update(constraint="uq_installation", set_={
        "install_path": stmt.excluded.install_path, "install_date": stmt.excluded.install_date,
        "last_seen": stmt.excluded.last_seen, "present": True, "removed_at": None,
        "sync_run_id": stmt.excluded.sync_run_id if run_id else Installation.sync_run_id})
    # only report observations whose installation set actually changed (new or re-appeared)
    newly = set(s.scalars(text("""
        SELECT DISTINCT o FROM unnest(CAST(:a AS bigint[]), CAST(:o AS bigint[])) AS t(a, o)
        WHERE NOT EXISTS (SELECT 1 FROM installation i WHERE i.asset_id = t.a AND i.observation_id = t.o AND i.present)
    """), {"a": [r["asset_id"] for r in rows], "o": [r["observation_id"] for r in rows]}).all())
    s.execute(stmt)
    return newly, skipped


def remove_installations(s: Session, pairs: list[tuple[str, str]]) -> set[int]:
    if not pairs:
        return set()
    obs_map, asset_map = _id_maps(s, {p[1] for p in pairs}, {p[0] for p in pairs})
    touched = set()
    for asset_id, software_id in pairs:
        oid, aid = obs_map.get(software_id), asset_map.get(asset_id)
        if oid is None or aid is None:
            continue
        res = s.execute(text("""UPDATE installation SET present = false, removed_at = now()
                                WHERE asset_id = :a AND observation_id = :o AND present"""), {"a": aid, "o": oid})
        if res.rowcount:
            touched.add(oid)
    return touched


def refresh_observation_counts(s: Session) -> None:
    s.execute(text("""
        WITH c AS (SELECT i.observation_id, count(*) AS n,
                          count(*) FILTER (WHERE a.asset_type = 'server') AS servers,
                          count(*) FILTER (WHERE a.asset_type = 'workstation') AS workstations
                   FROM installation i JOIN asset a ON a.id = i.asset_id
                   WHERE i.present AND a.present GROUP BY i.observation_id)
        UPDATE software_observation o SET asset_count = COALESCE(c.n, 0), server_count = COALESCE(c.servers, 0),
               workstation_count = COALESCE(c.workstations, 0)
        FROM software_observation o2 LEFT JOIN c ON c.observation_id = o2.id
        WHERE o.id = o2.id AND (o.asset_count, o.server_count, o.workstation_count)
              IS DISTINCT FROM (COALESCE(c.n, 0), COALESCE(c.servers, 0), COALESCE(c.workstations, 0))"""))


def _versions_of(s: Session, observation_ids: set[int]) -> set[int]:
    if not observation_ids:
        return set()
    return set(s.scalars(select(SoftwareObservation.software_version_id).where(
        SoftwareObservation.id.in_(observation_ids), SoftwareObservation.software_version_id.is_not(None))).all())


def _observations_of_assets(s: Session, asset_ids: set[int]) -> set[int]:
    if not asset_ids:
        return set()
    return set(s.scalars(select(Installation.observation_id).where(Installation.asset_id.in_(asset_ids))).all())


# ---------------------------------------------------------------------------------------------
# sync runs
# ---------------------------------------------------------------------------------------------
def full_sync(client, run_id: int) -> dict:
    health = client.health()
    stats = {"software": 0, "assets": 0, "installations": 0, "skipped_installations": 0}
    touched_obs: set[int] = set()
    changed_assets: set[int] = set()
    snapshot_seq = None
    for page in client.catalog_pages():
        snapshot_seq = page.get("snapshot_sequence", snapshot_seq)
        with session_scope() as s:
            touched_obs |= upsert_software(s, page["items"], run_id)
        stats["software"] += len(page["items"])
    for page in client.asset_pages():
        with session_scope() as s:
            changed_assets |= upsert_assets(s, page["items"], run_id)
        stats["assets"] += len(page["items"])
    for page in client.installation_pages():
        with session_scope() as s:
            newly, skipped = upsert_installations(s, page["items"], run_id)
            touched_obs |= newly
        stats["installations"] += len(page["items"])
        stats["skipped_installations"] += skipped
    with session_scope() as s:
        # sweep: whatever this full listing did not contain is no longer present
        gone_inst = s.scalars(text("""UPDATE installation SET present = false, removed_at = now()
                                      WHERE present AND sync_run_id IS DISTINCT FROM :r RETURNING observation_id"""),
                              {"r": run_id}).all()
        gone_obs = s.scalars(text("""UPDATE software_observation SET present = false, removed_at = now(), changed_at = now()
                                     WHERE present AND sync_run_id IS DISTINCT FROM :r RETURNING id"""), {"r": run_id}).all()
        gone_assets = s.scalars(text("""UPDATE asset SET present = false, removed_at = now()
                                        WHERE present AND sync_run_id IS DISTINCT FROM :r RETURNING id"""),
                                {"r": run_id}).all()
        stats.update(removed_installations=len(gone_inst), removed_software=len(gone_obs), removed_assets=len(gone_assets))
        touched_obs |= set(gone_inst) | set(gone_obs)
        changed_assets |= set(gone_assets)
        st = state(s)
        st.last_sequence = snapshot_seq if snapshot_seq is not None else health.get("head_sequence")
        st.last_full_sync_at = _now()
    return _finish(health, stats, touched_obs, changed_assets, full=True)


def _finish(health: dict, stats: dict, touched_obs: set[int], changed_assets: set[int], *, full: bool) -> dict:
    from app.matching.engine import Cause, rematch
    with session_scope() as s:
        refresh_observation_counts(s)
        touched_obs |= _observations_of_assets(s, changed_assets)
        pending = s.scalars(select(SoftwareObservation).where(
            (SoftwareObservation.id.in_(touched_obs)) | (SoftwareObservation.resolution_status == "pending"))).all()
        before = _versions_of(s, touched_obs)
        changed_versions = resolve_observations(s, list(pending))
        after = _versions_of(s, touched_obs)
        sv_scope = before | after | changed_versions
        st = state(s)
        st.inventory_as_of = _ts(health.get("inventory_as_of"))
        st.swip_version = str(health.get("api_version") or "")[:64]
    stats["observations_touched"] = len(touched_obs)
    stats["versions_rematched"] = len(sv_scope)
    if sv_scope:
        full_pass = len(sv_scope) > FULL_REMATCH_THRESHOLD
        m = rematch(sv_ids=None if full_pass else sv_scope,
                    cause=Cause("swip", "full"))
        stats["matching"] = m.as_dict()
    return stats


def run_sync(source) -> dict:
    """Apply one full snapshot from `source`. Records an inventory run and the sync state; raises on failure."""
    with session_scope() as s:
        st = state(s)
        st.last_attempt_at, st.status = _now(), "running"
        run = SwipSyncRun(kind="full", from_sequence=None)
        s.add(run)
        s.flush()
        run_id = run.id
    try:
        stats = full_sync(source, run_id)
    except Exception as exc:
        code = exc.code if isinstance(exc, InventoryError) else "INVENTORY_SYNC_FAILED"
        message = exc.message if isinstance(exc, InventoryError) else f"{type(exc).__name__}: {exc}"
        with session_scope() as s:
            st = state(s)
            st.status, st.last_error, st.last_error_code = "failed", message[:2000], code
            st.consecutive_failures += 1
            run = s.get(SwipSyncRun, run_id)
            run.status, run.error, run.finished_at = "failed", message[:2000], _now()
        log.error("inventory sync failed", extra={"code": code, "reason": message})
        raise
    finally:
        source.close()
    with session_scope() as s:
        st = state(s)
        st.status, st.last_success_at, st.last_error, st.last_error_code = "ok", _now(), None, None
        st.consecutive_failures = 0
        run = s.get(SwipSyncRun, run_id)
        run.status, run.finished_at, run.stats = "completed", _now(), stats
    log.info("inventory sync completed", extra={"stats": {k: v for k, v in stats.items() if k != "matching"}})
    return {"mode": "full", **stats}
