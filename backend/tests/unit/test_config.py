"""Configuration rules of the workspace standard + the safety rules enforced at load."""
import shutil
from pathlib import Path

import pytest
import yaml

from app.config import REPO_ROOT, ConfigError, Settings, load_config

CONFIG = REPO_ROOT / "config"


def _keys(d, prefix=""):
    out = set()
    for k, v in d.items():
        out.add(prefix + k)
        if isinstance(v, dict) and k not in ("ai", "user_roles", "group_roles"):   # data maps, not keys
            out |= _keys(v, f"{prefix}{k}.")
    return out



def test_shipped_config_loads():
    dev = Settings(CONFIG, "dev")
    assert dev.auth.mode == "none" and dev.auth.ldap.server_uri == "" and not hasattr(dev.cfg.app, "mode") and dev.inventory_files.enabled



def _copy(tmp_path, mutate):
    d = tmp_path / "config"
    shutil.copytree(CONFIG, d)
    data = yaml.safe_load((d / "config.yaml").read_text(encoding="utf-8"))
    mutate(data)
    (d / "config.yaml").write_text(yaml.safe_dump(data), encoding="utf-8")
    return d


def test_unknown_key_rejected(tmp_path):
    d = _copy(tmp_path, lambda c: c["bundles"].__setitem__("max_archve_mb", 5))
    with pytest.raises(ConfigError, match="max_archve_mb"):
        load_config(d, "dev")


def test_secret_in_yaml_rejected(tmp_path):
    d = _copy(tmp_path, lambda c: c["database"].__setitem__("password", "x"))
    with pytest.raises(ConfigError, match="secrets belong"):
        load_config(d, "dev")


def test_ldap_enabled_needs_server_domain_and_base_dn(tmp_path):
    d = _copy(tmp_path, lambda c: c["auth"]["ldap"].__setitem__("enabled", True))
    with pytest.raises(ConfigError, match="auth.ldap.server_uri"):
        load_config(d, "dev")


@pytest.mark.parametrize("section,key,value", [("app", "mode", "demo"), ("auth", "mode", "dev")])
def test_former_demo_settings_rejected(tmp_path, section, key, value):
    d = _copy(tmp_path, lambda c: c[section].__setitem__(key, value))
    with pytest.raises(ConfigError, match=f"{section}.{key}"):
        load_config(d, "dev")

