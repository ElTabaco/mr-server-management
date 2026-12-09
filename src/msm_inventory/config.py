"""CLI configuration (plan 1.8, e3, c3-a1). Stdlib only.

MSM_CONFIG names a JSON file; there is NO default path in code (Phase 2: the installed launcher sets it).
Keys (all optional, unknown keys refused):
  api_url           "http(s)://host[:port]" of the API
  state_dir         absolute dir: offline cache, backups, queues (no default)
  paths             {ssh_config, ssh_sudo, lock_dir, llm_registry, server_groups}: absolute paths, no
                    defaults
  allow_live_write  boolean, default false
  token_helper      absolute path of hermes_secrets.py (no default); run as `<python> HELPER get <name>`
  pre_switch_dir    absolute dir of the pre-switch copy (no default; written at G14, c3-a1)
URL:   env SERVER_MANAGEMENT_API_URL > api_url; none -> ConfigError (exit 2).
Token: env SERVER_MANAGEMENT_API_TOKEN > token_helper; none / failing helper / a token that is not printable
ASCII without whitespace (B11:c1) -> ConfigError (exit 2). The token is never printed, logged or put into an
error message.
"""

from __future__ import annotations

import json
import os
import subprocess  # noqa: S404 - only the configured token helper, argv list, no shell
import sys
import urllib.parse
from collections.abc import Mapping
from dataclasses import dataclass, field

__all__ = ["ENV_CONFIG", "ENV_TOKEN", "ENV_URL", "PATH_KEYS", "Config", "ConfigError", "api_token", "api_url"]
__all__ += ["load"]

ENV_CONFIG = "MSM_CONFIG"
ENV_URL = "SERVER_MANAGEMENT_API_URL"
ENV_TOKEN = "SERVER_MANAGEMENT_API_TOKEN"  # noqa: S105 - the NAME of the variable, not a value
PATH_KEYS = ("ssh_config", "ssh_sudo", "lock_dir", "llm_registry", "server_groups")
_DIR_KEYS = ("state_dir", "token_helper", "pre_switch_dir")
_KEYS = {"api_url", "paths", "allow_live_write", *_DIR_KEYS}
HELPER_TIMEOUT = 10


class ConfigError(ValueError):
    """Usage/config problem (exit 2). Messages name keys and variables, never values."""


@dataclass(frozen=True)
class Config:
    api_url: str | None = None
    state_dir: str | None = None
    paths: dict = field(default_factory=dict)
    allow_live_write: bool = False
    token_helper: str | None = None
    pre_switch_dir: str | None = None


def _abs(key: str, value: object) -> str:
    if not isinstance(value, str) or not os.path.isabs(value) or "\x00" in value:
        raise ConfigError(f"config {key} must be an absolute path")
    return value


def load(environ: Mapping[str, str] | None = None) -> Config:
    environ = os.environ if environ is None else environ
    path = environ.get(ENV_CONFIG)
    if not path:
        return Config()
    try:
        with open(path, encoding="utf-8") as fh:
            raw = json.load(fh)
    except (OSError, ValueError) as exc:
        raise ConfigError(f"{ENV_CONFIG} cannot be read as JSON ({type(exc).__name__})") from None
    if not isinstance(raw, dict):
        raise ConfigError(f"{ENV_CONFIG} must hold a JSON object")
    unknown = sorted(k for k in raw if k not in _KEYS)
    if unknown:
        raise ConfigError(f"unknown config key(s): {', '.join(unknown[:5])}")
    values: dict = {}
    if raw.get("api_url") is not None:
        values["api_url"] = _url(raw["api_url"], "config api_url")
    for key in _DIR_KEYS:
        if raw.get(key) is not None:
            values[key] = _abs(key, raw[key])
    paths = raw.get("paths") or {}
    if not isinstance(paths, dict) or any(k not in PATH_KEYS for k in paths):
        raise ConfigError(f"config paths may only name {', '.join(PATH_KEYS)}")
    values["paths"] = {k: _abs(f"paths.{k}", p) for k, p in paths.items()}
    live = raw.get("allow_live_write", False)
    if not isinstance(live, bool):
        raise ConfigError("config allow_live_write must be true or false")
    values["allow_live_write"] = live
    return Config(**values)


def _url(value: object, what: str) -> str:
    if not isinstance(value, str):
        raise ConfigError(f"{what} must be an http(s) URL")
    parts = urllib.parse.urlsplit(value)
    if parts.scheme not in ("http", "https") or not parts.hostname or parts.query or parts.fragment:
        raise ConfigError(f"{what} must be an http(s) URL without query or fragment")
    if parts.username or parts.password:
        raise ConfigError(f"{what} must not carry credentials")
    return value.rstrip("/")


def api_url(cfg: Config, environ: Mapping[str, str]) -> str:
    if environ.get(ENV_URL):
        return _url(environ[ENV_URL], ENV_URL)
    if cfg.api_url:
        return cfg.api_url
    raise ConfigError(f"no API URL: set {ENV_URL} or api_url in the {ENV_CONFIG} file")


TOKEN_MAX = 4096


def _check_token(token: str, source: str) -> str:
    """B11:c1: printable ASCII without whitespace only - http.client refuses a header with a control
    character in a ValueError that quotes the whole header. The message names the source, never the value."""
    if len(token) > TOKEN_MAX or not all("\x21" <= ch <= "\x7e" for ch in token):
        raise ConfigError(
            f"the API token from {source} must be printable ASCII without whitespace or control characters"
        )
    return token


def api_token(cfg: Config, environ: Mapping[str, str]) -> str:
    token = environ.get(ENV_TOKEN)
    if token:
        return _check_token(token, ENV_TOKEN)
    if cfg.token_helper:
        return _check_token(_from_helper(cfg.token_helper), "the token helper")
    raise ConfigError(f"no API token source: set {ENV_TOKEN} or token_helper in the {ENV_CONFIG} file")


def _from_helper(helper: str) -> str:
    try:
        res = subprocess.run(  # noqa: S603 - fixed argv, configured absolute helper path, no shell
            [sys.executable, helper, "get", ENV_TOKEN],
            capture_output=True,
            text=True,
            timeout=HELPER_TIMEOUT,
            check=False,
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise ConfigError(f"the token helper could not run ({type(exc).__name__})") from None
    token = res.stdout.strip()
    if res.returncode != 0 or not token or "\n" in token:
        raise ConfigError(f"the token helper gave no token (exit {res.returncode})")
    return token
