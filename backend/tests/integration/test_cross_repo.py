"""
Contract compatibility with the real producer: the aggregator (aggregator/) builds a fresh baseline +
delta with its own code (its test `test_contract_sample_for_the_manager`, own test database and key), and
both must import here unchanged. Skipped only when aggregator/.venv does not exist.
"""
import json
import os
import subprocess
from pathlib import Path

import pytest
from sqlalchemy import select

from app.bundles import coverage
from app.config import REPO_ROOT
from app.db import session_scope
from app.models import Bundle, Vulnerability
from tests.integration.support import import_bundle

pytestmark = pytest.mark.usefixtures("db")
AGGREGATOR = REPO_ROOT / "aggregator"


class _Trust:
    def __init__(self, path: Path):
        self.trust = path


def _produce(out: Path) -> tuple[Path, Path]:
    python = AGGREGATOR / ".venv" / "Scripts" / "python.exe"
    if not python.exists():
        python = AGGREGATOR / ".venv" / "bin" / "python"
    if not python.exists():
        pytest.skip("aggregator/.venv not found (create it to run this test)")
    r = subprocess.run([str(python), "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        "tests/test_bundles.py::test_contract_sample_for_the_manager"],
                       cwd=AGGREGATOR, env={**os.environ, "CONTRACT_SAMPLE_DIR": str(out)},
                       capture_output=True, text=True, timeout=600)
    assert r.returncode == 0, r.stdout[-3000:] + r.stderr[-2000:]
    base = next(out.glob("vulnbundle-*-000001-baseline-c1.7z"))
    delta = next(out.glob("vulnbundle-*-000002-delta-c1.7z"))
    return base, delta


def test_aggregator_bundles_import(tmp_path, monkeypatch):
    base, delta = _produce(tmp_path)
    trust = _Trust(tmp_path / "trust.json")
    key_id = json.loads(trust.trust.read_text())["keys"][0]["key_id"]
    b = import_bundle(base, trust, monkeypatch)
    assert b.status == "completed", (b.error_code, b.error_message)
    assert b.signature["key_id"] == key_id
    d = import_bundle(delta, trust, monkeypatch)
    assert d.status == "completed", (d.error_code, d.error_message)
    with session_scope() as s:
        bundles = s.scalars(select(Bundle).order_by(Bundle.sequence)).all()
        assert [x.sequence for x in bundles] == [1, 2] and bundles[1].previous_sequence == 1
        v = s.scalar(select(Vulnerability).where(Vulnerability.cve_id == "CVE-2021-44228"))
        assert v.revision_count >= 1 and "contract sample" in v.description
        assert coverage.intelligence_completeness(s)["state"] == "complete"
    assert d.stats["nvd"]["total"] == 1
