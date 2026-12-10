"""Configuration is read from environment variables only."""

from __future__ import annotations

import os
from dataclasses import dataclass
from functools import lru_cache


class ConfigError(RuntimeError):
    """Raised when the environment cannot produce a usable configuration."""


def _positive_int(name: str, default: int) -> int:
    raw = os.environ.get(name, "").strip()
    if not raw:
        return default
    try:
        value = int(raw)
    except ValueError as exc:
        raise ConfigError(f"{name} must be an integer") from exc
    if value <= 0:
        raise ConfigError(f"{name} must be positive")
    return value


@dataclass(frozen=True)
class Settings:
    database_url: str
    identity_mode: str = "gateway"
    gateway_token: str = ""
    service_token: str = ""
    max_bulk_items: int = 100
    duplicate_window_minutes: int = 1440
    max_page_size: int = 100

    @classmethod
    def from_env(cls) -> "Settings":
        database_url = os.environ.get("INTERACTION_DATABASE_URL", "").strip()
        if not database_url:
            raise ConfigError("INTERACTION_DATABASE_URL is not set")
        identity_mode = os.environ.get("INTERACTION_IDENTITY_MODE", "gateway").strip().lower()
        if identity_mode not in ("gateway", "dev_headers"):
            raise ConfigError("INTERACTION_IDENTITY_MODE must be gateway or dev_headers")
        return cls(
            database_url=database_url,
            identity_mode=identity_mode,
            gateway_token=os.environ.get("INTERACTION_GATEWAY_TOKEN", ""),
            service_token=os.environ.get("INTERACTION_SERVICE_TOKEN", ""),
            max_bulk_items=_positive_int("INTERACTION_MAX_BULK_ITEMS", 100),
            duplicate_window_minutes=_positive_int("INTERACTION_DUPLICATE_WINDOW_MINUTES", 1440),
            max_page_size=_positive_int("INTERACTION_MAX_PAGE_SIZE", 100),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.from_env()
