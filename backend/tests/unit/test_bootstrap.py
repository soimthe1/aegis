"""The application refuses a database created by the former demo mode."""
from types import SimpleNamespace

import pytest

from app.bootstrap import DemoDatabase, check_installation


class FakeSession:
    def __init__(self, value=None):
        self.row = SimpleNamespace(value=value) if value is not None else None
        self.added = []

    def get(self, model, key):
        return self.row

    def add(self, obj):
        self.added.append(obj)


def test_demo_database_refused():
    with pytest.raises(DemoDatabase):
        check_installation(FakeSession({"mode": "demo"}))


@pytest.mark.parametrize("value", [{"mode": "production"}, {"initialised_at": "2026-10-12T00:00:00+00:00"}])
def test_other_databases_accepted(value):
    check_installation(FakeSession(value))


def test_new_database_recorded_without_mode():
    s = FakeSession()
    check_installation(s)
    assert "mode" not in s.added[0].value and s.added[0].key == "installation"
