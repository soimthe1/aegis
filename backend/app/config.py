"""
All configuration lives here. Nothing else in the app reads config files or os.environ for
settings - import `settings` instead.

Two sources, never overlapping:

  config/config.yaml        every setting that is not a secret (mounted read-only in the container)
  environment               secrets only (DB_PASSWORD, ADMIN_PASSWORD, ...): docker compose passes
                            the repo-root .env; running from source loads the same file.
                            YAML refers to them by name (`*_env` keys).

Every section is a Pydantic model with extra="forbid", so an unknown or misspelt key stops the
application at startup with the offending key named.
"""
from __future__ import annotations

import os
from pathlib import Path
from typing import Literal

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, ValidationError, model_validator

from app import ai_providers

# backend/app/config.py -> backend/app -> backend -> repo root (local development).
REPO_ROOT = Path(__file__).resolve().parents[2]

# Config folder: <repo>/config locally, /app/config in the container (mounted read-only).
# PGVM_CONFIG_DIR exists for tests only.
_CONFIG_CANDIDATES = (REPO_ROOT / "config", Path("/app/config"))
CONFIG_DIR = Path(os.environ["PGVM_CONFIG_DIR"]) if os.environ.get("PGVM_CONFIG_DIR") else next(
    (p for p in _CONFIG_CANDIDATES if (p / "config.yaml").is_file()), _CONFIG_CANDIDATES[0]
)

# Development secrets. Never overrides a variable that is already set (compose env_file, tests).
load_dotenv(REPO_ROOT / ".env", override=False)

_SECRET_WORDS = ("password", "secret", "token", "api_key", "apikey", "private_key", "passphrase")


class ConfigError(RuntimeError):
    pass


class _Section(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AppSection(_Section):
    environment_label: str = "Production Air-Gap"     # shown in the header
    data_dir: str = "data"
    cors_origins: list[str] = []
    ui_dist_dir: str = "frontend/dist"                 # built UI served by the API (container: /app/ui)


class DatabaseSection(_Section):
    host: str = "localhost"
    port: int = 5432
    name: str = "vulnmgr"
    user: str = "vulnmgr"
    password_env: str = "DB_PASSWORD"
    pool_size: int = Field(10, ge=1, le=100)
    statement_timeout_seconds: int = Field(0, ge=0)    # 0 = server default


_ROLE = Literal["administrator", "security_analyst", "risk_approver", "asset_analyst", "read_only"]


class LdapSection(_Section):
    enabled: bool = False                              # THE sign-in switch: true = LDAP login page, false = no login
    server_uri: str = ""                               # ldaps://dc.example.org:636 (or ldap:// + StartTLS); TLS verified
    domain: str = ""                                   # users sign in as <user>@<domain> with their own password
    base_dn: str = ""                                  # e.g. DC=example,DC=org
    ca_file: str = ""                                  # internal CA (PEM); empty = system trust store
    timeout_seconds: int = Field(10, ge=1, le=60)
    user_roles: dict[str, _ROLE] = {}                  # sAMAccountName -> role (wins over groups)
    group_roles: dict[str, _ROLE] = {}                 # group CN -> role, first match in listed order
    default_role: _ROLE | Literal[""] = ""             # other domain users; "" = refused


class AuthSection(_Section):
    session_hours: int = Field(10, ge=1, le=168)
    cookie_secure: bool = False
    ldap: LdapSection = LdapSection()

    @property
    def mode(self) -> str:
        """"ldap" (login page, Active Directory) or "none" (no login: everyone is the built-in administrator)."""
        return "ldap" if self.ldap.enabled else "none"

    @model_validator(mode="after")
    def _ldap_complete(self):
        if self.ldap.enabled:
            missing = [k for k in ("server_uri", "domain", "base_dn") if not getattr(self.ldap, k).strip()]
            if missing:
                raise ValueError("auth.ldap.enabled is true but auth.ldap." + ", auth.ldap.".join(missing)
                                 + " is empty")
        return self


class BundlesSection(_Section):
    intake_dir: str = "data/bundles/intake"
    work_dir: str = "data/bundles/work"
    archive_dir: str = "data/bundles/archive"
    quarantine_dir: str = "data/bundles/quarantine"
    trust_store: str = "config/trust/bundle-signing-keys.json"
    seven_zip: str = "auto"
    archive_password_env: str = ""                     # empty = archives are not encrypted
    max_archive_mb: int = Field(8192, ge=1)
    max_uncompressed_mb: int = Field(20480, ge=1)
    max_file_mb: int = Field(2048, ge=1)
    max_entries: int = Field(200000, ge=10)
    max_ratio: int = Field(200, ge=2)
    tool_timeout_seconds: int = Field(3600, ge=10)
    intake_scan_seconds: int = Field(60, ge=5)
    upload_max_mb: int = Field(8192, ge=1)
    keep_work_dirs: bool = False


class InventoryFilesSection(_Section):
    """The software catalogue: CSV snapshots of the estate (docs/inventory-csv.md)."""
    enabled: bool = False
    intake_dir: str = "data/inventory/intake"          # watched: newest *.csv is imported as a full snapshot
    archive_dir: str = "data/inventory/archive"
    rejected_dir: str = "data/inventory/rejected"
    scan_seconds: int = Field(60, ge=5)
    upload_max_mb: int = Field(512, ge=1)


class MatchingSection(_Section):
    auto_map_confidence: float = Field(0.90, ge=0.5, le=1.0)
    review_floor_confidence: float = Field(0.40, ge=0.0, le=1.0)
    reconciliation_interval_hours: int = Field(168, ge=1)
    batch_size: int = Field(500, ge=10)


class FreshnessSection(_Section):
    intelligence_stale_hours: int = Field(48, ge=1)
    inventory_stale_hours: int = Field(24, ge=1)


class WorkerSection(_Section):
    poll_seconds: float = Field(2.0, gt=0)
    lease_seconds: int = Field(300, ge=30)
    heartbeat_seconds: int = Field(30, ge=5)
    max_attempts: int = Field(5, ge=1)
    retry_backoff_seconds: int = Field(30, ge=1)


class SmtpSection(_Section):
    enabled: bool = False
    host: str = ""
    port: int = 25
    starttls: bool = False
    sender: str = ""
    username: str = ""
    password_env: str = "SMTP_PASSWORD"


class SyslogSection(_Section):
    enabled: bool = False
    host: str = "localhost"
    port: int = 514


class WebhookSection(_Section):
    enabled: bool = False
    url: str = ""
    token_env: str = "ALERT_WEBHOOK_TOKEN"
    timeout_seconds: int = 10


class AlertsSection(_Section):
    evaluate_minutes: int = Field(15, ge=1)
    smtp: SmtpSection = SmtpSection()
    syslog: SyslogSection = SyslogSection()
    webhook: WebhookSection = WebhookSection()


class ReportsSection(_Section):
    output_dir: str = "data/reports"
    keep_days: int = Field(90, ge=1)


class LoggingSection(_Section):
    level: Literal["DEBUG", "INFO", "WARNING", "ERROR"] = "INFO"
    json_format: bool = True
    file: str = "logs/manager.log"                     # empty = stdout only


class AiSection(_Section):
    narratives_profile: str = "default"                # ai: profile used for optional narratives


class Config(_Section):
    ai: dict = {}
    app: AppSection = AppSection()
    database: DatabaseSection = DatabaseSection()
    auth: AuthSection = AuthSection()
    bundles: BundlesSection = BundlesSection()
    inventory_files: InventoryFilesSection = InventoryFilesSection()
    matching: MatchingSection = MatchingSection()
    freshness: FreshnessSection = FreshnessSection()
    worker: WorkerSection = WorkerSection()
    alerts: AlertsSection = AlertsSection()
    reports: ReportsSection = ReportsSection()
    logging: LoggingSection = LoggingSection()
    ai_features: AiSection = AiSection()


def reject_secrets(node, path: str = "") -> None:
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


def load_config(config_dir: Path, app_env: str) -> tuple[Config, list[str]]:
    base = config_dir / "config.yaml"
    if not base.is_file():
        raise ConfigError(f"config.yaml not found in {config_dir}")
    data, loaded = _read_yaml(base), [str(base)]
    reject_secrets(data)
    try:
        cfg = Config(**data)
    except ValidationError as exc:
        problems = "; ".join(f"{'.'.join(str(p) for p in e['loc'])}: {e['msg']}" for e in exc.errors())
        raise ConfigError(f"configuration invalid: {problems}") from exc
    return cfg, loaded


class Settings:
    """Resolved settings. Paths are absolute; secrets are read lazily from the environment."""

    def __init__(self, config_dir: Path = CONFIG_DIR, app_env: str | None = None) -> None:
        self.app_env = (app_env or os.environ.get("APP_ENV", "dev")).strip().lower()
        self.config_dir = config_dir
        self.cfg, self.config_files_loaded = load_config(config_dir, self.app_env)
        self.project_root = config_dir.parent
        ai_providers.configure(self.cfg.ai, base_dir=self.project_root)

    # -- convenience ---------------------------------------------------------------
    def __getattr__(self, name):                       # settings.bundles, settings.inventory_files, ...
        return getattr(self.cfg, name)

    def path(self, value: str) -> Path:
        p = Path(value)
        return p if p.is_absolute() else (self.project_root / p)

    @staticmethod
    def secret(env_name: str) -> str:
        return os.environ.get(env_name, "") if env_name else ""

    def database_url(self) -> str:
        override = os.environ.get("PGVM_DATABASE_URL")     # tests point at a separate database
        if override:
            return override
        db = self.cfg.database
        from urllib.parse import quote
        password = quote(self.secret(db.password_env), safe="")
        return f"postgresql+psycopg://{quote(db.user, safe='')}:{password}@{db.host}:{db.port}/{db.name}"


settings = Settings()
