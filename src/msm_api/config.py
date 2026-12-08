"""API configuration from the environment (plan 1.6, a4). Stdlib only.

MSM_DB_HOST (required), MSM_DB_PORT=5432, MSM_DB_NAME=msm, MSM_DB_APP_USER=msm_app, MSM_DB_APP_PASSWORD,
MSM_API_RW_TOKEN and MSM_API_RO_TOKEN (required, >= 32 characters, different), MSM_LOG_LEVEL=info,
MSM_API_MAX_BODY_BYTES=8388608 (8 MiB; request bodies above it -> 413, B7:a2).
The API never reads an admin credential: the migrate entrypoint has its own configuration.
Errors name the variable and the rule, never a value; secrets are excluded from repr().
"""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass, field

__all__ = ["DEFAULT_MAX_BODY_BYTES", "MIN_TOKEN_CHARS", "ConfigError", "Settings", "load"]

MIN_TOKEN_CHARS = 32
DEFAULT_MAX_BODY_BYTES = 8 * 1024 * 1024
LOG_LEVELS = ("debug", "info", "warning", "error", "critical")


class ConfigError(ValueError):
    """The API configuration is invalid (message names the variable, never its value)."""


@dataclass(frozen=True)
class Settings:
    db_host: str
    db_port: int
    db_name: str
    db_user: str
    db_password: str | None = field(repr=False)
    rw_token: str = field(repr=False)
    ro_token: str = field(repr=False)
    log_level: str = "info"
    max_body_bytes: int = DEFAULT_MAX_BODY_BYTES

    def conninfo_kwargs(self) -> dict:
        """psycopg connection keywords of the app role (the password stays out of any DSN string)."""
        kw = {"host": self.db_host, "port": self.db_port, "dbname": self.db_name, "user": self.db_user}
        if self.db_password:
            kw["password"] = self.db_password
        return kw


def _token(env: Mapping[str, str], var: str) -> str:
    value = env.get(var) or ""
    if len(value) < MIN_TOKEN_CHARS:
        raise ConfigError(f"{var} must be set and at least {MIN_TOKEN_CHARS} characters long")
    if any(c.isspace() for c in value) or not value.isprintable():
        raise ConfigError(f"{var} must not contain whitespace or control characters")
    return value


def load(env: Mapping[str, str] | None = None) -> Settings:
    env = os.environ if env is None else env
    host = env.get("MSM_DB_HOST") or ""
    if not host:
        raise ConfigError("MSM_DB_HOST must be set")
    try:
        port = int(env.get("MSM_DB_PORT") or "5432")
    except ValueError:
        raise ConfigError("MSM_DB_PORT must be an integer") from None
    if not 0 < port < 65536:
        raise ConfigError("MSM_DB_PORT must be a TCP port")
    rw = _token(env, "MSM_API_RW_TOKEN")
    ro = _token(env, "MSM_API_RO_TOKEN")
    if rw == ro:
        raise ConfigError("MSM_API_RW_TOKEN and MSM_API_RO_TOKEN must differ")
    level = (env.get("MSM_LOG_LEVEL") or "info").lower()
    if level not in LOG_LEVELS:
        raise ConfigError(f"MSM_LOG_LEVEL must be one of {', '.join(LOG_LEVELS)}")
    try:
        max_body = int(env.get("MSM_API_MAX_BODY_BYTES") or DEFAULT_MAX_BODY_BYTES)
    except ValueError:
        raise ConfigError("MSM_API_MAX_BODY_BYTES must be an integer") from None
    if max_body < 1:
        raise ConfigError("MSM_API_MAX_BODY_BYTES must be positive")
    return Settings(
        db_host=host,
        db_port=port,
        db_name=env.get("MSM_DB_NAME") or "msm",
        db_user=env.get("MSM_DB_APP_USER") or "msm_app",
        db_password=env.get("MSM_DB_APP_PASSWORD") or None,
        rw_token=rw,
        ro_token=ro,
        log_level=level,
        max_body_bytes=max_body,
    )
