"""CSV inventory snapshots (app/inventory/files.py): import, sweep on the next snapshot, refusals."""
import pytest
from sqlalchemy import select

from app.db import session_scope
from app.models import Asset, Installation, SoftwareObservation
from app.inventory.files import import_file
from app.inventory.sync import InventoryError

pytestmark = pytest.mark.usefixtures("db")

HEADER = "hostname,asset_type,os_family,criticality,software_name,software_version,publisher\n"


def _write(tmp_path, name, body):
    p = tmp_path / name
    p.write_text(HEADER + body, encoding="utf-8")
    return p


def test_snapshot_then_sweep(tmp_path):
    first = _write(tmp_path, "a.csv",
                   "WEB01,server,linux,high,OpenSSL,3.0.2,OpenSSL Project\n"
                   "WEB01,server,linux,high,nginx,1.18.0,\n"
                   "PC-7,workstation,windows,,7-Zip,19.00,Igor Pavlov\n"
                   "EMPTY-HOST,server,linux,,,,\n")
    stats = import_file(first)
    assert (stats["assets"], stats["software"], stats["installations"]) == (3, 3, 3)
    with session_scope() as s:
        web = s.scalar(select(Asset).where(Asset.hostname == "WEB01"))
        assert (web.asset_type, web.criticality, web.present) == ("server", "high", True)
        assert s.scalar(select(SoftwareObservation).where(SoftwareObservation.raw_name == "7-Zip")).platform == "windows"

    # PC-7 is gone and nginx was upgraded: both must be swept, nothing deleted
    import_file(_write(tmp_path, "b.csv", "WEB01,server,linux,high,OpenSSL,3.0.2,OpenSSL Project\n"
                                          "WEB01,server,linux,high,nginx,1.24.0,\n"))
    with session_scope() as s:
        present = {a.hostname: a.present for a in s.scalars(select(Asset))}
        assert present == {"WEB01": True, "PC-7": False, "EMPTY-HOST": False}
        live = {o.raw_version for o in s.scalars(select(SoftwareObservation).where(
            SoftwareObservation.raw_name == "nginx", SoftwareObservation.present))}
        assert live == {"1.24.0"}
        assert s.query(Installation).filter(Installation.present).count() == 2


def test_bad_files_are_refused_without_touching_inventory(tmp_path):
    import_file(_write(tmp_path, "ok.csv", "WEB01,server,linux,,nginx,1.18.0,\n"))
    with pytest.raises(InventoryError) as e:
        import_file(_write(tmp_path, "empty.csv", ""))
    assert e.value.code == "INVENTORY_CSV_EMPTY"
    bad = tmp_path / "bad.csv"
    bad.write_text("host,name\nx,y\n", encoding="utf-8")
    with pytest.raises(InventoryError) as e:
        import_file(bad)
    assert e.value.code == "INVENTORY_CSV_COLUMNS"
    with session_scope() as s:
        assert s.scalar(select(Asset).where(Asset.hostname == "WEB01")).present
