"""Provenance source strings (plan 1.9, A2, s3, c2-e5; T36). Stdlib only.

A `--source` argument is `PREFIX:REF`; the whole string is stored as `ref`, the prefix gives the provenance
`kind` of the msm-snapshot/2 source object {kind, ref, at}:

    vault:<file>#<anchor>                      notes   (e.g. vault:Projects/Server-Groups.md#Compute:L12)
    skill:<name>/references/<file>#<heading>   notes
    notes:<where>                              notes   (an agent extraction citing a file/line)
    survey:<host>@<UTC>                        survey
    import:<artifact>                          import  (ssh_config, ssh_sudo, lock_registry, lock_audit,
                                                        llm_registry, server_groups)
    owner:<date or note>                       owner
    api:<route>:<id>                           api
    derived:<rule>                             derived

The string is single-line text of at most 500 characters (no control or separator characters); `at` is the
given UTC time or now. parse() raises SourceError (a ValueError) naming the rule, never echoing the value.
The fact lists say which values carry a source (the API's c2-e5 rule): a set value of these keys, every
attribute key as `attributes.<k>`; is_container_host counts as set only when true (hosts.py _is_set).
"""

from __future__ import annotations

import datetime as dt
import re

__all__ = [
    "HOST_FACTS",
    "KINDS",
    "NIC_FACTS",
    "PREFIXES",
    "SERVICE_FACTS",
    "SourceError",
    "fact_keys",
    "parse",
]

KINDS = ("import", "notes", "survey", "owner", "api", "derived")
PREFIXES = {
    "vault": "notes",
    "skill": "notes",
    "notes": "notes",
    "survey": "survey",
    "import": "import",
    "owner": "owner",
    "api": "api",
    "derived": "derived",
}
IMPORT_ARTIFACTS = ("ssh_config", "ssh_sudo", "lock_registry", "lock_audit", "llm_registry", "server_groups")
HOST_FACTS = ("device_hostname", "role", "purpose_restriction", "status", "is_container_host", "notes_link")
NIC_FACTS = ("ifname", "ip", "mac", "kind", "dhcp", "reservation")
SERVICE_FACTS = ("namespace", "argo_app", "endpoint_url", "lb_ip", "port", "protocol", "repo_url", "status")
MAX_LEN = 500
UTC = r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z"
_BAD_CHARS = re.compile(r"[\x00-\x1f\x7f-\x9f\u2028\u2029]")
_REF_RULES = {
    "vault": (re.compile(r"[^#]+#.+"), "vault:<file>#<anchor>"),
    "skill": (re.compile(r"[^#/]+/[^#]+#.+"), "skill:<name>/references/<file>#<heading>"),
    "survey": (re.compile(r"[a-z0-9][a-z0-9._-]{0,62}@" + UTC), "survey:<host>@<UTC>"),
    "import": (re.compile("|".join(IMPORT_ARTIFACTS)), "import:<artifact>"),
}
_UTC_RE = re.compile(UTC)


class SourceError(ValueError):
    pass


def _now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse(text: object, at: str | None = None) -> dict:
    """PREFIX:REF -> {kind, ref, at} (module docstring)."""
    if not isinstance(text, str) or not text:
        raise SourceError("a source must be PREFIX:REF")
    if len(text) > MAX_LEN or _BAD_CHARS.search(text):
        raise SourceError(f"a source is single-line text of at most {MAX_LEN} characters")
    prefix, sep, ref = text.partition(":")
    if not sep or prefix not in PREFIXES:
        raise SourceError(f"a source must start with one of {', '.join(PREFIXES)} and ':'")
    if not ref.strip():
        raise SourceError("the reference after the prefix must not be blank")
    rule = _REF_RULES.get(prefix)
    if rule is not None and not rule[0].fullmatch(ref):
        raise SourceError(f"a {prefix} source has the form {rule[1]}")
    stamp = _now() if at is None else at
    if not _UTC_RE.fullmatch(stamp):
        raise SourceError("at must be YYYY-MM-DDTHH:MM:SSZ")
    return {"kind": PREFIXES[prefix], "ref": text, "at": stamp}


def is_set(key: str, value: object) -> bool:
    return value is not None and not (key == "is_container_host" and value is False)


def fact_keys(row: dict, facts: tuple) -> list[str]:
    """The keys of ROW that carry a source: set fact values, then attributes.<k> (dict order)."""
    keys = [k for k in facts if is_set(k, row.get(k))]
    keys += [f"attributes.{k}" for k in row.get("attributes") or {}]
    return keys
