"""
All configuration lives here. Nothing else in the app reads YAML files or os.environ for settings.

Two sources, never overlapping:

  config/config.yaml        every setting that is not a secret (mounted read-only in the container)
  environment               secrets only, referenced from YAML by `*_env` keys:
                            DATABASE_PASSWORD, BUNDLE_SIGNING_KEY, NVD_API_KEY,
                            BUNDLE_ARCHIVE_PASSWORD.
                            Loaded from .env (never overriding variables that are already set);
                            docker compose passes them in the environment.

The loader rejects unknown keys (pydantic extra="forbid") and secret-looking keys in YAML.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Any, Literal
from urllib.parse import quote

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError, field_validator, model_validator

# aggregator/config.py -> aggregator -> repo root (development) or /app (container).
REPO_ROOT = Path(__file__).resolve().parents[1]
CONFIG_DIR = REPO_ROOT / "config"
# one copy of the contract: <repo>/docs/contracts in development, /app/docs/contracts in the container
_CONTRACTS = next((p for p in (REPO_ROOT / "docs" / "contracts", REPO_ROOT.parent / "docs" / "contracts")
                   if p.is_dir()), REPO_ROOT / "docs" / "contracts")
CONTRACT_SCHEMA = _CONTRACTS / "offline-bundle-v1.schema.json"

load_dotenv(REPO_ROOT / ".env", override=False)

# Words that mark a secret: such keys belong in .env, never in YAML (a key ending in _env names the variable).
_SECRET_WORDS = ("password", "secret", "token", "api_key", "apikey", "private_key", "seed")


class ConfigError(RuntimeError):
    pass


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Schedule(_Strict):
    """Interval schedule aligned to UTC midnight: slots start at offset + k * every_minutes."""

    enabled: bool = True
    every_minutes: int = Field(60, ge=1, le=525600)
    offset_minutes: int = Field(0, ge=0, le=1439)


class Reconcile(Schedule):
    enabled: bool = False
    every_minutes: int = Field(43200, ge=60, le=525600)
    lookback_days: int = Field(0, ge=0)  # 0 = whole corpus


class ProviderBase(_Strict):
    enabled: bool = True
    required: bool = True
    mode: Literal["live", "fixture"] = "live"
    fixture_path: str = ""
    timeout_seconds: float = Field(120, gt=0)
    max_retries: int = Field(5, ge=0, le=20)
    backoff_seconds: float = Field(10, ge=0)
    schedule: Schedule = Schedule()


class NvdConfig(ProviderBase):
    base_url: str = "https://services.nvd.nist.gov/rest/json/cves/2.0"
    api_key_env: str = "NVD_API_KEY"
    results_per_page: int = Field(2000, ge=1, le=2000)
    delay_with_key_seconds: float = Field(0.7, ge=0)
    delay_without_key_seconds: float = Field(6.5, ge=0)
    overlap_minutes: int = Field(15, ge=0, le=1440)
    max_window_days: int = Field(120, ge=1, le=120)
    reconcile: Reconcile = Reconcile()


class SnapshotConfig(ProviderBase):
    url: str
    keep_snapshots: int = Field(14, ge=1)


class Providers(_Strict):
    nvd: NvdConfig
    kev: SnapshotConfig
    epss: SnapshotConfig


class Paths(_Strict):
    data_dir: str = "data"
    dispatch_dir: str = "data/dispatch"
    work_dir: str = "data/work"
    log_file: str = ""  # empty: stdout only


class Database(_Strict):
    host: str = "127.0.0.1"
    port: int = 5432
    name: str = "aggregator"
    user: str = "aggregator"
    password_env: str = "DATABASE_PASSWORD"
    pool_size: int = Field(5, ge=1, le=50)


class Producer(_Strict):
    id: str = Field(..., pattern=r"^[A-Za-z0-9._-]{1,64}$")


class Signing(_Strict):
    key_id: str = Field(..., pattern=r"^[A-Za-z0-9._-]{1,64}$")
    private_key_env: str = "BUNDLE_SIGNING_KEY"


class Archive(_Strict):
    seven_zip: str = "auto"
    compression_level: int = Field(7, ge=0, le=9)
    timeout_seconds: int = Field(3600, ge=10)
    encrypt: bool = False
    password_env: str = "BUNDLE_ARCHIVE_PASSWORD"


class Bundles(_Strict):
    nvd_lines_per_file: int = Field(5000, ge=1, le=5000)
    skip_empty_delta: bool = True
    auto_baseline: bool = True                    # build the first baseline as soon as every feed has synced
    delta_schedule: Schedule = Schedule(every_minutes=1440, offset_minutes=360)


class Jobs(_Strict):
    poll_seconds: float = Field(2, gt=0)
    lease_seconds: int = Field(300, ge=10)
    max_attempts: int = Field(3, ge=1, le=20)
    backoff_base_seconds: int = Field(30, ge=1)
    backoff_max_seconds: int = Field(3600, ge=1)
    recover_every_seconds: int = Field(30, ge=1)


class Worker(_Strict):
    heartbeat_seconds: int = Field(15, ge=1)
    stale_after_seconds: int = Field(90, ge=5)
    scheduler_enabled: bool = True
    scheduler_tick_seconds: int = Field(30, ge=1)


class AuthLdap(_Strict):
    enabled: bool = False              # same switch as the manager: true = LDAP login page, false = no login
    server_uri: str = ""               # ldaps://dc.example.org:636 (or ldap:// + StartTLS); TLS always verified
    domain: str = ""                   # users sign in as <user>@<domain> with their own password
    base_dn: str = ""
    ca_file: str = ""                  # internal CA (PEM); empty = system trust store
    timeout_seconds: int = Field(10, ge=1, le=60)
    allowed_groups: list[str] = []     # AD group names allowed into the console; empty = every directory user

    @model_validator(mode="after")
    def _complete(self):
        if self.enabled:
            missing = [k for k in ("server_uri", "domain", "base_dn") if not getattr(self, k).strip()]
            if missing:
                raise ValueError("auth.ldap.enabled is true but " + ", ".join(f"auth.ldap.{k}" for k in missing)
                                 + " is empty")
        return self


class Auth(_Strict):
    session_hours: int = Field(12, ge=1, le=720)
    cookie_secure: bool = False
    ldap: AuthLdap = AuthLdap()

    @property
    def enabled(self) -> bool:
        return self.ldap.enabled


class Logging(_Strict):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"


class ConfigModel(_Strict):
    producer: Producer
    paths: Paths = Paths()
    database: Database = Database()
    signing: Signing
    archive: Archive = Archive()
    bundles: Bundles = Bundles()
    providers: Providers
    jobs: Jobs = Jobs()
    worker: Worker = Worker()
    auth: Auth = Auth()
    logging: Logging = Logging()

    @field_validator("providers")
    @classmethod
    def _fixture_paths(cls, v: Providers) -> Providers:
        for name in ("nvd", "kev", "epss"):
            p = getattr(v, name)
            if p.mode == "fixture" and not p.fixture_path:
                raise ValueError(f"providers.{name}: mode fixture needs fixture_path")
        return v


def reject_secrets(node: Any, path: str = "") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            lowered = str(key).lower()
            if any(word in lowered for word in _SECRET_WORDS) and not lowered.endswith("_env"):
                raise ConfigError(f"{path}{key}: secrets belong in .env, not in config YAML")
            reject_secrets(value, f"{path}{key}.")


def _read_yaml(path: Path) -> dict:
    with path.open(encoding="utf-8") as fh:
        data = yaml.safe_load(fh) or {}
    if not isinstance(data, dict):
        raise ConfigError(f"{path}: expected a mapping at the top level")
    return data


def load_config_dict(config_dir: Path, app_env: str) -> tuple[dict, list[str]]:
    base = config_dir / "config.yaml"
    if not base.is_file():
        raise ConfigError(f"config.yaml not found in {config_dir}")
    data, loaded = _read_yaml(base), [str(base)]
    return data, loaded


def reject_placeholders(node: Any, path: str = "") -> None:
    if isinstance(node, dict):
        for key, value in node.items():
            reject_placeholders(value, f"{path}{key}.")
    elif isinstance(node, str) and "__SET_ME__" in node:
        raise ConfigError(f"{path.rstrip('.')}: still __SET_ME__ - set it in config/config.yaml")


class Settings:
    """Resolved, validated settings. Paths are absolute."""

    def __init__(self, data: dict, *, app_env: str = "dev", files: list[str] | None = None,
                 base_dir: Path = REPO_ROOT) -> None:
        reject_secrets(data)
        reject_placeholders(data)
        try:
            self.cfg = ConfigModel(**data)
        except ValidationError as exc:
            raise ConfigError(f"config.yaml: {exc}") from exc
        self.raw = data
        self.app_env = app_env
        self.config_files_loaded = files or []
        self.base_dir = base_dir
        self.data_dir = self.path(self.cfg.paths.data_dir)
        self.dispatch_dir = self.path(self.cfg.paths.dispatch_dir)
        self.work_dir = self.path(self.cfg.paths.work_dir)
        self.snapshot_dir = self.data_dir / "snapshots"

    @classmethod
    def load(cls, config_dir: Path = CONFIG_DIR, app_env: str | None = None) -> "Settings":
        env = (app_env or os.environ.get("APP_ENV", "dev")).strip().lower()
        data, files = load_config_dict(config_dir, env)
        return cls(data, app_env=env, files=files, base_dir=config_dir.parent)

    def path(self, value: str) -> Path:
        p = Path(value)
        return p if p.is_absolute() else (self.base_dir / p)

    @staticmethod
    def secret(env_name: str) -> str:
        return os.environ.get(env_name, "").strip()

    def database_url(self, name: str | None = None) -> str:
        db = self.cfg.database
        pw = quote(self.secret(db.password_env), safe="")
        return f"postgresql+psycopg://{quote(db.user, safe='')}:{pw}@{db.host}:{db.port}/{name or db.name}"

    def public_view(self) -> dict:
        """Effective non-secret configuration for the Settings page (YAML never holds secrets)."""
        return self.cfg.model_dump()
