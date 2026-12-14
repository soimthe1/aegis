"""
Software catalogue from CSV snapshots of the whole estate.

This is the inventory source (docs/inventory-csv.md).

One row per installation (hostname + software); a row with an empty software_name lists an asset with
no software. Each file is a COMPLETE snapshot: it is fed to inventory.sync.full_sync, so whatever the previous
snapshot had and this one lacks is marked not present (never deleted).

Files arrive in inventory_files.intake_dir (dropped by a scheduled export from SCCM, Intune, osquery, ...)
or through the upload API. The newest file wins; older ones still waiting are archived unread.
"""
from __future__ import annotations

import csv
import hashlib
import io
import logging
import shutil
from datetime import datetime, timezone
from pathlib import Path

from app.config import settings
from app.jobs.registry import JobContext, handler
from app.inventory.sync import InventoryError

log = logging.getLogger("app.inventory.files")

REQUIRED = ("hostname", "software_name")
ASSET_FIELDS = ("fqdn", "asset_type", "environment", "business_unit", "criticality", "owner", "location")
PLATFORMS = {"windows", "linux", "macos"}


def _clean(v) -> str | None:
    v = (v or "").strip()
    return v or None


def _bool(v) -> bool | None:
    v = (v or "").strip().lower()
    return {"true": True, "yes": True, "1": True, "false": False, "no": False, "0": False}.get(v)


class CsvInventory:
    """An inventory source for sync.full_sync: health, *_pages, close."""

    def __init__(self, path: Path):
        self.path = Path(path)
        self.assets: dict[str, dict] = {}
        self.software: dict[str, dict] = {}
        self.installations: dict[tuple[str, str], dict] = {}
        self._parse()

    def _parse(self) -> None:
        raw = self.path.read_bytes()
        try:
            text = raw.decode("utf-8-sig")
        except UnicodeDecodeError as exc:
            raise InventoryError("INVENTORY_CSV_ENCODING", f"{self.path.name} is not UTF-8") from exc
        reader = csv.DictReader(io.StringIO(text))
        cols = {(c or "").strip().lower() for c in reader.fieldnames or []}
        missing = [c for c in REQUIRED if c not in cols]
        if missing:
            raise InventoryError("INVENTORY_CSV_COLUMNS", f"{self.path.name}: missing column(s) {', '.join(missing)}")
        now = datetime.fromtimestamp(self.path.stat().st_mtime, timezone.utc).isoformat()
        for n, row in enumerate(reader, start=2):
            row = {(k or "").strip().lower(): v for k, v in row.items() if k}
            host = _clean(row.get("hostname"))
            if not host:
                raise InventoryError("INVENTORY_CSV_ROW", f"{self.path.name} line {n}: hostname is empty")
            asset_id = host.lower()
            family = (_clean(row.get("os_family")) or "").lower() or None
            a = self.assets.setdefault(asset_id, {"asset_id": asset_id, "hostname": host, "last_seen": now,
                                                  "os": {}, "ip_addresses": []})
            for k in ASSET_FIELDS:
                if _clean(row.get(k)):
                    a[k] = _clean(row.get(k)).lower() if k in ("asset_type", "criticality") else _clean(row.get(k))
            for k in ("name", "version"):
                if _clean(row.get(f"os_{k}")):
                    a["os"][k] = _clean(row.get(f"os_{k}"))
            if family:
                a["os"]["family"] = family
            if _bool(row.get("internet_facing")) is not None:
                a["internet_facing"] = _bool(row.get("internet_facing"))
            for ip in (row.get("ip_addresses") or "").replace(",", ";").split(";"):
                if ip.strip() and ip.strip() not in a["ip_addresses"]:
                    a["ip_addresses"].append(ip.strip())

            name = _clean(row.get("software_name"))
            if not name:
                continue                                    # asset-only row
            version, publisher = _clean(row.get("software_version")), _clean(row.get("publisher"))
            platform = (_clean(row.get("platform")) or family or "").lower()
            platform = platform if platform in PLATFORMS else ("other" if platform else None)
            key = "\x1f".join((name.lower(), (version or "").lower(), (publisher or "").lower(), platform or ""))
            sid = "csv-" + hashlib.sha256(key.encode()).hexdigest()[:24]
            self.software.setdefault(sid, {"software_id": sid, "name": name, "version": version, "publisher": publisher,
                                           "platform": platform, "source_type": (_clean(row.get("source_type")) or "csv").lower(),
                                           "attributes": {}, "last_seen": now})
            self.installations[(asset_id, sid)] = {"asset_id": asset_id, "software_id": sid,
                                                   "install_path": _clean(row.get("install_path")),
                                                   "install_date": _clean(row.get("install_date")), "last_seen": now}
        if not self.assets:
            # an empty snapshot would mark the whole estate removed
            raise InventoryError("INVENTORY_CSV_EMPTY", f"{self.path.name} has no rows; refusing to treat it as an empty estate")
        self.as_of = now

    def health(self) -> dict:
        return {"status": "ok", "api_version": "csv-1", "inventory_as_of": self.as_of, "head_sequence": None}

    def _pages(self, items):
        items = list(items)
        size = 1000
        for i in range(0, max(len(items), 1), size):
            yield {"items": items[i:i + size], "next_cursor": None}

    def catalog_pages(self):
        return self._pages(self.software.values())

    def asset_pages(self):
        return self._pages(self.assets.values())

    def installation_pages(self):
        return self._pages(self.installations.values())

    def close(self) -> None:
        pass


def import_file(path: Path) -> dict:
    """Parse and apply one snapshot (full sync). Raises InventoryError on a bad file."""
    from app.inventory.sync import run_sync
    return run_sync(CsvInventory(path))


def _dirs() -> tuple[Path, Path, Path]:
    cfg = settings.inventory_files
    dirs = settings.path(cfg.intake_dir), settings.path(cfg.archive_dir), settings.path(cfg.rejected_dir)
    for d in dirs:
        d.mkdir(parents=True, exist_ok=True)
    return dirs


def _move(src: Path, folder: Path) -> None:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    shutil.move(str(src), folder / f"{stamp}-{src.name}")


def scan_intake() -> dict:
    """Import the newest *.csv in the intake folder; archive the older ones unread (superseded)."""
    intake, archive, rejected = _dirs()
    files = sorted(intake.glob("*.csv"), key=lambda p: p.stat().st_mtime)
    if not files:
        return {"imported": None}
    newest, superseded = files[-1], files[:-1]
    for f in superseded:
        _move(f, archive)
    try:
        stats = import_file(newest)
    except InventoryError as exc:
        _move(newest, rejected)
        log.error("inventory file rejected", extra={"file": newest.name, "code": exc.code, "reason": exc.message})
        raise
    _move(newest, archive)
    return {"imported": newest.name, "superseded": [f.name for f in superseded], **stats}


@handler("inventory_scan")
def inventory_scan_job(ctx: JobContext, payload: dict) -> dict:
    if not settings.inventory_files.enabled:
        return {"skipped": "inventory_files.enabled is false"}
    return scan_intake()
