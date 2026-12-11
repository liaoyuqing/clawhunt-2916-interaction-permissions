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


def _flag(name: str, default: bool) -> bool:
    """Parse a boolean switch; only an absent variable falls back to ``default``.

    A variable that is present but blank is a misconfiguration, not a request
    for the default: ``INTERACTION_SERVICE_READ_ENABLED=`` (an empty value in a
    deployment template) must stop the process, otherwise the security switch
    would silently fail open. An unrecognised value such as "ture" is refused
    for the same reason.
    """

    raw = os.environ.get(name)
    if raw is None:
        return default
    value = raw.strip().lower()
    if value in ("1", "true", "yes", "on"):
        return True
    if value in ("0", "false", "no", "off"):
        return False
    raise ConfigError(
        f"{name} must be one of true/false/1/0/yes/no/on/off, got {raw!r}"
    )


@dataclass(frozen=True)
class Settings:
    database_url: str
    identity_mode: str = "gateway"
    app_env: str = ""
    gateway_token: str = ""
    service_token: str = ""
    service_read_enabled: bool = False
    max_bulk_items: int = 100
    duplicate_window_minutes: int = 1440
    max_page_size: int = 100

    @classmethod
    def from_env(cls) -> "Settings":
        database_url = os.environ.get("INTERACTION_DATABASE_URL", "").strip()
        if not database_url:
            raise ConfigError("INTERACTION_DATABASE_URL is not set")
        app_env = os.environ.get("APP_ENV", "").strip().lower()
        identity_mode = os.environ.get("INTERACTION_IDENTITY_MODE", "gateway").strip().lower()
        if identity_mode not in ("gateway", "dev"):
            raise ConfigError("INTERACTION_IDENTITY_MODE must be gateway or dev")
        # Header-only identity is a local development aid. It must be opted into
        # explicitly and can never be enabled in a production environment.
        if identity_mode == "dev" and app_env in ("production", "prod"):
            raise ConfigError(
                "INTERACTION_IDENTITY_MODE=dev is refused when APP_ENV=production"
            )
        # The gateway token is the only thing that separates a trusted gateway
        # from a caller that made the headers up. Gateway mode therefore
        # refuses to start without one instead of trusting every request.
        gateway_token = os.environ.get("INTERACTION_GATEWAY_TOKEN", "").strip()
        if identity_mode == "gateway" and not gateway_token:
            raise ConfigError("INTERACTION_GATEWAY_TOKEN is not set")
        return cls(
            database_url=database_url,
            identity_mode=identity_mode,
            app_env=app_env,
            gateway_token=gateway_token,
            service_token=os.environ.get("INTERACTION_SERVICE_TOKEN", ""),
            # The permission matrix grants service bulk_write only, so reading
            # interaction records is denied by default. A deployment that runs a
            # read-capable synchronisation account opts in explicitly here; the
            # organisation predicate still applies when it does.
            service_read_enabled=_flag("INTERACTION_SERVICE_READ_ENABLED", False),
            max_bulk_items=_positive_int("INTERACTION_MAX_BULK_ITEMS", 100),
            duplicate_window_minutes=_positive_int("INTERACTION_DUPLICATE_WINDOW_MINUTES", 1440),
            max_page_size=_positive_int("INTERACTION_MAX_PAGE_SIZE", 100),
        )


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    return Settings.from_env()
