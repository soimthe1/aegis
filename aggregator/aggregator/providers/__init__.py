"""Provider registry. Order here is the order of providers in manifests and in the UI."""
from __future__ import annotations

from ..config import Settings
from ..http import Http
from .base import Provider, ProviderValidationError, Selection, SnapshotProvider  # noqa: F401
from .epss import EpssProvider
from .kev import KevProvider
from .nvd import NvdProvider

REGISTRY: dict[str, type[Provider]] = {"nvd": NvdProvider, "kev": KevProvider, "epss": EpssProvider}


def enabled(settings: Settings) -> list[str]:
    return [name for name in REGISTRY if getattr(settings.cfg.providers, name).enabled]


def get(settings: Settings, name: str, http: Http | None = None) -> Provider:
    if name not in REGISTRY:
        raise KeyError(f"unknown provider {name!r}; known: {', '.join(REGISTRY)}")
    return REGISTRY[name](settings, http)
