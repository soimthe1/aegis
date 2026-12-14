"""
In-memory inventory source for the integration tests: the same shape files.CsvInventory produces, so
inventory.sync.run_sync(store) exercises the real snapshot sync without writing CSV files.
"""
from __future__ import annotations

from datetime import datetime, timezone

from tests.inventory_fixture import dataset


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class Store:
    def __init__(self):
        built = dataset.build()
        counts: dict[str, int] = {}
        for inst in built["installations"]:
            counts[inst["software_id"]] = counts.get(inst["software_id"], 0) + 1
        self.software = {sid: dataset.software_record(sid, sw, counts.get(sid, 0)) for sid, sw in built["software"].items()}
        self.assets = {a["asset_id"]: a for a in built["assets"]}
        self.installations = {(i["asset_id"], i["software_id"]): i for i in built["installations"]}

    def install(self, asset_id: str, sw: tuple) -> None:
        sid = dataset.software_id(sw)
        self.software.setdefault(sid, dataset.software_record(sid, sw, 0))
        if (asset_id, sid) not in self.installations:
            self.installations[(asset_id, sid)] = {
                "asset_id": asset_id, "software_id": sid, "install_path": None,
                "install_date": datetime.now(timezone.utc).date().isoformat(), "first_seen": _now(), "last_seen": _now()}
            self.software[sid]["installation_count"] += 1

    def uninstall(self, asset_id: str, sid: str) -> None:
        if self.installations.pop((asset_id, sid), None) is None:
            return
        self.software[sid]["installation_count"] -= 1
        if self.software[sid]["installation_count"] <= 0:
            self.software.pop(sid)

    # -- inventory source interface (inventory.sync.full_sync) --------------------------------
    def health(self) -> dict:
        return {"status": "ok", "api_version": "test", "inventory_as_of": _now(), "head_sequence": None}

    def catalog_pages(self):
        yield {"items": list(self.software.values())}

    def asset_pages(self):
        yield {"items": list(self.assets.values())}

    def installation_pages(self):
        yield {"items": list(self.installations.values())}

    def close(self) -> None:
        pass
