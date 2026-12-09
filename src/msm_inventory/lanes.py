"""Lock-exception lanes (plan 1.6 lane rule, p5): the ONLY lane implementation.
Used by the builder, the API, rename and delete.

Key K of an exception links host H when K's value is a string that
  - equals H's name, one of its aliases or one of its IPs, or
  - is a URL whose host part is one of them: equal (case-insensitive), or for a host name/alias also an FQDN
    `<token>.<domain>` (an IP is never an FQDN label).
lane(K) = K's prefix before the first `_` when that prefix starts >= 2 keys of the exception and one of them
ends in `_for_review`, `_url` or `_model`; otherwise `main`. A lane's keys = every key with that prefix in
field order; a `main` link means the whole exception belongs to H (keys = every key). Lanes appear in the
order of their first linking key. Pure: the input is never changed. Stdlib only.
"""

from __future__ import annotations

import ipaddress
from collections.abc import Iterable, Mapping
from urllib.parse import urlsplit

__all__ = ["LANE_SUFFIXES", "MAIN", "lane_of", "lanes", "linked_host"]

MAIN = "main"
LANE_SUFFIXES = ("_for_review", "_url", "_model")


def _is_ip(token: str) -> bool:
    try:
        ipaddress.ip_address(token)
    except ValueError:
        return False
    return True


def _url_host(value: str) -> str | None:
    try:
        parts = urlsplit(value)
        host = parts.hostname
    except ValueError:
        return None
    return host if parts.scheme and host else None


def _matches(value: str, token: str, *, fqdn: bool) -> bool:
    if value == token:
        return True
    host = _url_host(value)
    if host is None:
        return False
    token = token.lower()
    if fqdn:
        return not _is_ip(token) and host.startswith(token + ".")
    return host == token


def linked_host(value: object, hosts: Mapping[str, Iterable[str]]) -> str | None:
    """The host whose name/alias/IP VALUE names, or None. An exact match beats an FQDN match (a dotted name
    such as `a.b` is linked to host `a.b`, not to host `a`); otherwise the first host in HOSTS order."""
    if not isinstance(value, str) or not value:
        return None
    for fqdn in (False, True):
        for name, tokens in hosts.items():
            if any(t and _matches(value, t, fqdn=fqdn) for t in tokens):
                return name
    return None


def lane_of(key: str, keys: Iterable[str]) -> str:
    keys = list(keys)
    prefix = key.split("_", 1)[0]
    if "_" not in key:
        return MAIN
    same = [k for k in keys if "_" in k and k.split("_", 1)[0] == prefix]
    if len(same) >= 2 and any(k.endswith(LANE_SUFFIXES) for k in same):
        return prefix
    return MAIN


def lanes(fields: Mapping[str, object], hosts: Mapping[str, Iterable[str]]) -> list[dict]:
    """[{lane, host, keys}] of one exception's FIELDS (file order).

    HOSTS = {name: [name, aliases..., ips...]}."""
    keys = list(fields)
    hosts = {name: list(tokens) for name, tokens in hosts.items()}
    out: list[dict] = []
    seen: set[tuple[str, str]] = set()
    for key in keys:
        host = linked_host(fields[key], hosts)
        if host is None:
            continue
        lane = lane_of(key, keys)
        if (lane, host) in seen:
            continue
        seen.add((lane, host))
        lane_keys = keys if lane == MAIN else [k for k in keys if lane_of(k, keys) == lane]
        out.append({"lane": lane, "host": host, "keys": list(lane_keys)})
    return out
