"""Shared pydantic models of the API (T13; read-only for later route tasks: they import, never edit).

The wire form of a host is the msm-snapshot/2 host (plan 1.4). Write models list the fields a client may set;
unknown keys are refused (extra="forbid"). Value rules (names, SSH options, secret NAMES, single-line text,
secret_guard) are applied by snapshot.validate on the assembled host, so the API and the import share them.
"""

from __future__ import annotations

from typing import Literal

from pydantic import BaseModel, ConfigDict, Field

__all__ = ["LOCK_KEYS", "Access", "HostCreate", "HostWrite", "Interface", "Source", "lock_key_paths"]

LOCK_KEYS = ("lock", "lock_seq")


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Source(_Strict):
    kind: Literal["import", "notes", "survey", "owner", "api", "derived"]
    ref: str = Field(min_length=1)
    at: str = Field(min_length=1)


class Interface(_Strict):
    ifname: str | None = None
    ip: str | None = None
    mac: str | None = None
    kind: str | None = None
    dhcp: bool | None = None
    reservation: bool | None = None
    is_primary: bool = False
    ord: int | None = None
    attributes: dict = Field(default_factory=dict)
    sources: dict[str, Source] = Field(default_factory=dict)


class Access(_Strict):
    protocol: Literal["ssh", "adb", "http"]
    port: int | None = Field(default=None, ge=1, le=65535)
    credential_ref: str | None = None
    sudo_secret_ref: str | None = None
    password_login: bool = False
    attributes: dict = Field(default_factory=dict)


class HostWrite(_Strict):
    """PUT body (and the merged PATCH result): every writable field of a host."""

    entity_type: str = "server"
    group: str
    device_hostname: str | None = None
    role: str | None = None
    purpose_restriction: str | None = None
    status: str | None = None
    is_container_host: bool = False
    notes_link: str | None = None
    aliases: list[str] = Field(default_factory=list)
    interfaces: list[Interface] = Field(default_factory=list)
    access: list[Access] = Field(default_factory=list)
    ssh_options: list[tuple[str, str]] = Field(default_factory=list)
    attributes: dict = Field(default_factory=dict)
    sources: dict[str, Source] = Field(default_factory=dict)


class HostCreate(HostWrite):
    name: str


WRITABLE = tuple(HostWrite.model_fields)


def lock_key_paths(value: object, path: str = "$") -> list[str]:
    """Paths of the `lock` (top level) and `lock_seq` (any depth) keys of a write payload (a2)."""
    out: list[str] = []
    if isinstance(value, dict):
        for k, v in value.items():
            p = f"{path}.{k}"
            if k == "lock_seq" or (k == "lock" and path == "$"):
                out.append(p)
            else:
                out.extend(lock_key_paths(v, p))
    elif isinstance(value, list):
        for i, v in enumerate(value):
            out.extend(lock_key_paths(v, f"{path}[{i}]"))
    return out
