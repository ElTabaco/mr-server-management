"""Snapshot contract `msm-snapshot/2` (plan 1.4) between builder, API and generators. Stdlib only.

normalize(doc) -> a NEW document: optional keys filled (scalars None, lists [], `attributes`/`sources` {}),
lists sorted canonically (groups and lock_exceptions by sort_order, then name/id; hosts, services and
entity_types by name; lock_audit by seq; artifact_texts by (artifact, slot); interfaces and events by ord).
Idempotent; the input is never mutated.

validate(doc) -> [Issue(path, kind, reason)] (empty = valid). Every field is checked with its validate.py kind
(names, aliases, SSH patterns/keywords/options, secret NAMES, attribute keys, single-line text, comments,
markdown cells, registry values), plus the structural rules of plan 1.2-1.6 (fixed artifact-text slots, lock
states, protocols, IPs, MACs, source kinds, references to groups/hosts, unique names) and secret_guard on
every key and string leaf (kind "secret"). LLM leaves must be JSON or a yamltags tag (plan 1.6):
`{"$yaml": "date" | "timestamp" | "float", "v": str}`; a layout node may also be `{"$ref": "<table.column>"}`.
Reasons never contain the offending value; a bad mapping key is reported at the mapping's path.
"""

from __future__ import annotations

import copy
import ipaddress
import math
import re
from collections.abc import Callable
from typing import NamedTuple

from msm_inventory import secret_guard
from msm_inventory import validate as v
from msm_inventory.parsers.lock_audit import IDENTIFIER_KEYS as AUDIT_IDENTIFIER_KEYS

__all__ = ["FORMAT", "TAG_KINDS", "Issue", "normalize", "validate"]

FORMAT = "msm-snapshot/2"
TAG_KINDS = ("date", "timestamp", "float")
ARTIFACTS = ("ssh_config", "ssh_sudo", "lock_registry", "server_groups")
TEXT_SLOTS = (
    ("ssh_config", "header"),
    ("ssh_config", "defaults"),
    ("lock_registry", "header"),
    ("lock_registry", "exceptions_comment"),
    ("ssh_sudo", "password_login_comment"),
    ("llm_registry", "header"),
)
SOURCE_KINDS = ("import", "notes", "survey", "owner", "api", "derived")
AUDIT_SOURCES = ("local", "api", "import", "lock-sync")
LOCK_STATES = ("LOCKED", "UNLOCKED")
PROTOCOLS = ("ssh", "adb", "http")
MAC_RE = re.compile(r"[0-9a-f]{2}(:[0-9a-f]{2}){5}")
REF_RE = re.compile(r"[a-z_]+\.[a-z_]+")

_TOP_LISTS = (
    "artifact_texts",
    "entity_types",
    "groups",
    "hosts",
    "services",
    "lock_exceptions",
    "lock_audit",
)
_GROUP = {
    "description": None,
    "usage_rule": None,
    "hard_restriction": None,
    "sort_order": None,
    "ssh_blank_after_comment": True,  # B4B5:r6 - SSH config: blank line between group comment and hosts
}
_GROUP_LISTS = ("ssh_comment",)
_VAULT = {"heading": None}
_VAULT_LISTS = ("intro", "columns")
_HOST = {
    "entity_type": None,
    "group": None,
    "device_hostname": None,
    "role": None,
    "purpose_restriction": None,
    "status": None,
    "is_container_host": False,
    "notes_link": None,
    "lock": None,
    "hardware": None,
    "os": None,
    "llm": None,
    "vault_row": None,
}
_HOST_LISTS = ("aliases", "interfaces", "access", "ssh_options", "storage", "doc_links", "events", "disks")
_LOCK = {
    "state": "LOCKED",
    "unlocked_for": None,
    "unlocked_by_text": None,
    "unlocked_at": None,
    "lock_seq": None,
}
_LLM = {"record_name": None, "revision": None}
_HOST_TEXT = ("device_hostname", "role", "purpose_restriction", "status", "notes_link")

# B7:s1 - closed key set of every object (a key outside it is an issue of kind "unknown_key"). The importer
# builds its rows from fixed column tuples, never from these keys; the closed sets keep a document from
# smuggling data past validation (and keep diff/round trips exact).
HW_KEYS = ("vendor", "model", "cpu", "cpu_cores", "cpu_threads", "memory_mb", "gpu", "arch")
OS_KEYS = ("os_name", "os_version", "kernel", "arch")
STORAGE_KEYS = ("mount", "fs", "size_bytes", "export_rule", "purpose")
# P2-D8: physical disks (table disk, migration 0006) - an additive host list of msm-snapshot/2
DISK_KEYS = ("name", "model", "size_bytes", "kind", "transport", "rotational")
DISK_KINDS = ("ssd", "hdd", "nvme", "sd", "emmc", "usb", "unknown")
LLM_KEYS = (
    "model",
    "quantization",
    "backend",
    "context_length",
    "endpoint",
    "objective",
    "state",
    "llm_active",
    "workload_lock",
    "authorized_workload",
    "lock_owner",
    "lock_reason",
)
KEYS = {
    "top": ("format", "settings", *_TOP_LISTS),
    "group": (
        "name",
        "sort_order",
        "description",
        "usage_rule",
        "hard_restriction",
        "ssh_comment",
        "ssh_blank_after_comment",
        "vault",
        "attributes",
    ),
    "vault": ("heading", "intro", "columns"),
    "host": ("name", *_HOST, *_HOST_LISTS, "artifacts", "attributes", "sources"),
    "interface": (
        "ifname",
        "ip",
        "mac",
        "kind",
        "dhcp",
        "reservation",
        "is_primary",
        "ord",
        "attributes",
        "sources",
    ),
    "access": ("protocol", "port", "credential_ref", "sudo_secret_ref", "password_login", "attributes"),
    "artifact": ("sort_order", "names", "comment_before"),
    "lock": (*_LOCK, "extra", "extra_order"),
    "hardware": (*HW_KEYS, "attributes", "sources"),
    "os": (*OS_KEYS, "attributes", "sources"),
    "storage": (*STORAGE_KEYS, "ord", "attributes", "sources"),
    "disk": (*DISK_KEYS, "ord", "attributes", "sources"),
    "llm": ("record_name", "sort_order", "revision", *LLM_KEYS, "checklist", "layout", "attributes"),
    "vault_row": ("cells", "sort_order"),
    "doc_link": ("kind", "target", "title"),
    "event": ("kind", "ord", "detail", "at_text", "action", "task", "source"),
    "source": ("kind", "ref", "at"),
    "service": (
        "name",
        "kind",
        "host",
        "namespace",
        "argo_app",
        "lb_ip",
        "port",
        "protocol",
        "endpoint_url",
        "repo_url",
        "status",
        "attributes",
        "sources",
    ),
    "exception": ("id", "fields", "field_order", "sort_order", "lanes"),
    "lane": ("lane", "host", "keys"),
    "audit": ("seq", "line", "key_order", "source", "natural_key"),
    "artifact_text": ("artifact", "slot", "body"),
    "entity_type": ("name", "applies_to", "description", "required_facts", "attributes"),
}


class Issue(NamedTuple):
    path: str
    kind: str
    reason: str


def _fill(d: dict, scalars: dict, lists: tuple = (), maps: tuple = ()) -> None:
    for k, default in scalars.items():
        d.setdefault(k, default)
    for k in lists:
        if d.get(k) is None:
            d[k] = []
    for k in maps:
        if d.get(k) is None:
            d[k] = {}


def _by_order(key: str) -> Callable[[dict], tuple]:
    def sort_key(item: dict) -> tuple:
        order = item.get("sort_order") if isinstance(item, dict) else None
        return (order is None, order if isinstance(order, int | float) else 0, str(item.get(key, "")))

    return sort_key


def _sorted(items: list, key: Callable) -> list:
    if all(isinstance(i, dict) for i in items):
        return sorted(items, key=key)
    return items


def normalize(doc: dict) -> dict:
    """Return the canonical form of DOC (see module docstring)."""
    out = copy.deepcopy(doc)
    out.setdefault("format", FORMAT)
    if out.get("settings") is None:
        out["settings"] = {}
    for k in _TOP_LISTS:
        if out.get(k) is None:
            out[k] = []
    for g in out["groups"]:
        if isinstance(g, dict):
            _fill(g, _GROUP, _GROUP_LISTS, ("attributes",))
            g.setdefault("vault", None)
            if isinstance(g["vault"], dict):
                _fill(g["vault"], _VAULT, _VAULT_LISTS)
    for h in out["hosts"]:
        if not isinstance(h, dict):
            continue
        _fill(h, _HOST, _HOST_LISTS, ("artifacts", "attributes", "sources"))
        h["interfaces"] = _sorted(h["interfaces"], lambda i: (i.get("ord") is None, i.get("ord") or 0))
        h["events"] = _sorted(h["events"], lambda e: (e.get("ord") is None, e.get("ord") or 0))
        for i in h["interfaces"]:
            if isinstance(i, dict):
                _fill(i, {}, (), ("attributes", "sources"))
                for k in ("dhcp", "reservation"):  # B7:d1 - null = absent (the export omits it)
                    if k in i and i[k] is None:
                        del i[k]
        for a in h["access"]:
            if isinstance(a, dict) and a.get("attributes") in ({}, None) and "attributes" in a:
                del a["attributes"]  # B7:d1 - empty = absent (the export omits it)
        for art in h["artifacts"].values() if isinstance(h["artifacts"], dict) else ():
            if isinstance(art, dict):
                _fill(art, {"sort_order": None}, ("names", "comment_before"))
        if isinstance(h["lock"], dict):
            _fill(h["lock"], _LOCK, ("extra_order",), ("extra",))
        if isinstance(h["llm"], dict):
            _fill(h["llm"], _LLM, ("layout",), ("checklist",))
        if isinstance(h["vault_row"], dict):
            _fill(h["vault_row"], {"sort_order": None}, (), ("cells",))
        for fact in ("hardware", "os"):
            if isinstance(h[fact], dict):
                _fill(h[fact], {}, (), ("attributes", "sources"))
        for s in h["storage"] + h["disks"]:
            if isinstance(s, dict):
                _fill(s, {}, (), ("attributes", "sources"))
    for s in out["services"]:
        if isinstance(s, dict):
            _fill(s, {"host": None}, (), ("attributes", "sources"))
            if "repo_url" in s and s["repo_url"] is None:
                del s["repo_url"]  # B7:d1 - null = absent (the export omits it)
    for e in out["lock_exceptions"]:
        if isinstance(e, dict):
            _fill(e, {"sort_order": None}, ("field_order", "lanes"), ("fields",))
    for a in out["lock_audit"]:
        if isinstance(a, dict):
            _fill(a, {}, ("key_order",), ("line",))
    out["groups"] = _sorted(out["groups"], _by_order("name"))
    out["lock_exceptions"] = _sorted(out["lock_exceptions"], _by_order("id"))
    for k in ("hosts", "services", "entity_types"):
        out[k] = _sorted(out[k], lambda i: str(i.get("name", "")))
    out["lock_audit"] = _sorted(out["lock_audit"], lambda a: (a.get("seq") is None, a.get("seq") or 0))
    out["artifact_texts"] = _sorted(
        out["artifact_texts"], lambda t: (str(t.get("artifact", "")), str(t.get("slot", "")))
    )
    return out


class _Checker:
    def __init__(self) -> None:
        self.issues: list[Issue] = []

    def add(self, path: str, kind: str, reason: str) -> None:
        self.issues.append(Issue(path, kind, reason))

    def kind(self, path: str, kind: str, value: object, *, nullable: bool = True) -> bool:
        if value is None and nullable:
            return True
        try:
            if kind == "note":
                v.check_note(value)
            elif kind == "journal_text":
                v.check_journal_text(value)
            elif kind == "ssh_sudo_comment":
                v.check_ssh_sudo_comment(value)
            else:
                v.check(kind, value)
        except v.ValidationError as exc:
            self.add(path, kind, exc.reason)
            return False
        return True

    def closed(self, path: str, obj: dict | None, keyset: str, required: tuple = ()) -> None:
        """B7:s1 - keys outside KEYS[keyset] -> one `unknown_key` issue at PATH (the key is never echoed);
        a missing or null REQUIRED key -> a `required` issue at its path."""
        if not isinstance(obj, dict):
            return
        if any(k not in KEYS[keyset] for k in obj):
            self.add(path, "unknown_key", f"unknown key; allowed: {', '.join(KEYS[keyset])}")
        for k in required:
            if obj.get(k) is None:
                self.add(f"{path}.{k}", "required", "must be set")

    def mapping(self, path: str, value: object, *, nullable: bool = False) -> dict | None:
        if value is None and nullable:
            return None
        if not isinstance(value, dict):
            self.add(path, "structure", "must be an object")
            return None
        return value

    def items(self, path: str, value: object) -> list:
        if not isinstance(value, list):
            self.add(path, "structure", "must be a list")
            return []
        return value

    def one_of(self, path: str, value: object, allowed: tuple, *, nullable: bool = False) -> None:
        if value is None and nullable:
            return
        if value not in allowed:
            self.add(path, "enum", f"must be one of {', '.join(allowed)}")

    def json_values(self, path: str, value: object, kind: str = "text") -> None:
        """Keys follow the attribute-key rule; every string leaf follows KIND."""
        obj = self.mapping(path, value)
        if obj is None:
            return
        for key, item in obj.items():
            if not isinstance(key, str) or not v.ATTRIBUTE_KEY_RE.fullmatch(key):
                self.add(path, "attribute_key", "mapping keys must match ^[a-z][a-z0-9_]{0,63}$")
                continue
            if kind == "registry_value":
                self.kind(f"{path}.{key}", kind, item)
            else:
                self.leaves(f"{path}.{key}", item, kind)

    def registry_keys(self, path: str, value: object, reserved: frozenset) -> None:
        """B10:k1: a registry word (version, default_state, hosts, ...) is never an extra/exception key."""
        if isinstance(value, dict):
            for key in value:
                if key in reserved:
                    self.add(f"{path}.{key}", "registry_key", "is a word of the registry format itself")

    def leaves(self, path: str, value: object, kind: str) -> None:
        if isinstance(value, str):
            self.kind(path, kind, value)
        elif isinstance(value, list):
            for i, item in enumerate(value):
                self.leaves(f"{path}[{i}]", item, kind)
        elif isinstance(value, dict):
            for key, item in value.items():
                self.leaves(f"{path}.{key}", item, kind)

    def texts(self, path: str, obj: dict, keys: tuple) -> None:
        for k in keys:
            self.kind(f"{path}.{k}", "text", obj.get(k))

    def lines(self, path: str, value: object, kind: str) -> None:
        for i, item in enumerate(self.items(path, value)):
            self.kind(f"{path}[{i}]", kind, item, nullable=False)

    def sources(self, path: str, value: object) -> None:
        obj = self.mapping(path, value)
        for key, src in (obj or {}).items():
            sp = f"{path}.{key}"
            s = self.mapping(sp, src)
            if s is None:
                continue
            self.closed(sp, s, "source")
            self.one_of(f"{sp}.kind", s.get("kind"), SOURCE_KINDS)
            self.kind(f"{sp}.ref", "text", s.get("ref"), nullable=False)
            self.kind(f"{sp}.at", "text", s.get("at"))


def _check_tags(c: _Checker, path: str, value: object) -> None:
    """JSON-only leaves; tag dicts must be well-formed (plan 1.6 wire form)."""
    if isinstance(value, bool) or value is None or isinstance(value, int | str):
        return
    if isinstance(value, float):
        if not math.isfinite(value):
            c.add(path, "tag", "non-finite float must be tagged {$yaml: float}")
        return
    if isinstance(value, list):
        for i, item in enumerate(value):
            _check_tags(c, f"{path}[{i}]", item)
        return
    if isinstance(value, dict):
        if "$yaml" in value:
            ok = (
                set(value) == {"$yaml", "v"}
                and value["$yaml"] in TAG_KINDS
                and isinstance(value["v"], str)
                and (value["$yaml"] != "float" or value["v"] in ("inf", "-inf", "nan"))
            )
            if not ok:
                c.add(path, "tag", "a $yaml tag must be {$yaml: date|timestamp|float, v: <string>}")
            return
        if "$ref" in value:
            if (
                set(value) != {"$ref"}
                or not isinstance(value["$ref"], str)
                or not REF_RE.fullmatch(value["$ref"])
            ):
                c.add(path, "tag", "a $ref node must be {$ref: <table.column>}")
            return
        for key, item in value.items():
            if not isinstance(key, str):
                c.add(path, "tag", "mapping keys must be strings")
                continue
            _check_tags(c, f"{path}.{key}", item)
        return
    c.add(path, "tag", f"{type(value).__name__} is not JSON; use a $yaml tag or plain data")


def _check_secrets(c: _Checker, path: str, value: object) -> None:
    if isinstance(value, str):
        if secret_guard.is_secret_value(value):
            c.add(path, "secret", "secret-shaped value")
    elif isinstance(value, list | tuple):
        for i, item in enumerate(value):
            _check_secrets(c, f"{path}[{i}]", item)
    elif isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and secret_guard.is_secret_value(key):
                c.add(f"{path}.{secret_guard.REDACTED_KEY}", "secret", "secret-shaped key")
                continue
            if isinstance(key, str) and secret_guard.is_secret_key(key):
                c.add(f"{path}.{key}", "secret", "secret-named key")
                continue
            _check_secrets(c, f"{path}.{key}", item)


def _check_artifact_text(c: _Checker, path: str, t: dict) -> None:
    if (t.get("artifact"), t.get("slot")) not in TEXT_SLOTS:
        c.add(path, "artifact_text", "unknown artifact/slot")
        return
    body = t.get("body")
    if not isinstance(body, str):
        c.add(f"{path}.body", "artifact_text", "body must be a string")
        return
    lines = body.split("\n") if body else []  # "" = an empty slot (no lines)
    try:  # B4B5:c1 - the renderer grammar of the slot (comment lines only, or the 'Host *' block)
        v.check_artifact_text(t["artifact"], t["slot"], lines)
    except v.ValidationError as exc:
        c.add(f"{path}.body", exc.kind, exc.reason)


def _check_group(c: _Checker, path: str, g: dict) -> None:
    c.closed(path, g, "group")
    c.kind(f"{path}.name", "group_name", g.get("name"), nullable=False)
    c.texts(path, g, ("description", "usage_rule", "hard_restriction"))
    c.lines(f"{path}.ssh_comment", g.get("ssh_comment", []), "comment")
    if not isinstance(g.get("ssh_blank_after_comment", True), bool):
        c.add(f"{path}.ssh_blank_after_comment", "structure", "must be a boolean")
    vault = c.mapping(f"{path}.vault", g.get("vault"), nullable=True)
    if vault is not None:
        c.closed(f"{path}.vault", vault, "vault")
        c.kind(f"{path}.vault.heading", "text", vault.get("heading"))
        c.lines(f"{path}.vault.intro", vault.get("intro", []), "text")
        c.lines(f"{path}.vault.columns", vault.get("columns", []), "markdown_cell")
    c.json_values(f"{path}.attributes", g.get("attributes", {}))


def _check_host(c: _Checker, path: str, h: dict, groups: set, entity_types: set) -> None:
    c.closed(path, h, "host")
    c.kind(f"{path}.name", "host_name", h.get("name"), nullable=False)
    et = h.get("entity_type")
    if (
        c.kind(f"{path}.entity_type", "host_name", et)
        and entity_types
        and et is not None
        and et not in entity_types
    ):
        c.add(f"{path}.entity_type", "reference", "unknown entity type")
    if h.get("group") is not None and h.get("group") not in groups:
        c.add(f"{path}.group", "reference", "unknown group")
    c.texts(path, h, _HOST_TEXT)
    if not isinstance(h.get("is_container_host", False), bool):
        c.add(f"{path}.is_container_host", "structure", "must be a boolean")
    c.lines(f"{path}.aliases", h.get("aliases", []), "alias")
    for i, nic in enumerate(c.items(f"{path}.interfaces", h.get("interfaces", []))):
        p = f"{path}.interfaces[{i}]"
        nic = c.mapping(p, nic) or {}
        c.closed(p, nic, "interface")
        c.texts(p, nic, ("ifname", "kind"))
        for key in ("dhcp", "reservation"):
            if nic.get(key) is not None and not isinstance(nic[key], bool):
                c.add(f"{p}.{key}", "structure", "must be a boolean")
        if nic.get("ip") is not None:
            try:
                ipaddress.ip_address(nic["ip"])
            except (ValueError, TypeError):
                c.add(f"{p}.ip", "ip", "must be an IPv4/IPv6 address")
        if nic.get("mac") is not None and not (isinstance(nic["mac"], str) and MAC_RE.fullmatch(nic["mac"])):
            c.add(f"{p}.mac", "mac", "must be a lower-case MAC (six hex pairs joined by colons)")
        c.json_values(f"{p}.attributes", nic.get("attributes", {}))
        c.sources(f"{p}.sources", nic.get("sources", {}))
    for i, acc in enumerate(c.items(f"{path}.access", h.get("access", []))):
        p = f"{path}.access[{i}]"
        acc = c.mapping(p, acc) or {}
        c.closed(p, acc, "access")
        c.one_of(f"{p}.protocol", acc.get("protocol"), PROTOCOLS)
        c.kind(f"{p}.credential_ref", "secret_name", acc.get("credential_ref"))
        c.kind(f"{p}.sudo_secret_ref", "secret_name", acc.get("sudo_secret_ref"))
        c.json_values(f"{p}.attributes", acc.get("attributes", {}))
    for i, opt in enumerate(c.items(f"{path}.ssh_options", h.get("ssh_options", []))):
        p = f"{path}.ssh_options[{i}]"
        if not (isinstance(opt, list) and len(opt) == 2):
            c.add(p, "structure", "must be [keyword, value]")
            continue
        if c.kind(f"{p}[0]", "ssh_keyword", opt[0], nullable=False):
            canonical = v._KEYWORD_BY_LOWER[opt[0].lower()]  # noqa: SLF001 - the one keyword table
            c.kind(f"{p}[1]", f"ssh_option.{canonical}", opt[1], nullable=False)
    arts = c.mapping(f"{path}.artifacts", h.get("artifacts", {})) or {}
    for name, art in arts.items():
        p = f"{path}.artifacts.{name}"
        if name not in ARTIFACTS:
            c.add(f"{path}.artifacts", "artifact", "unknown artifact")
            continue
        art = c.mapping(p, art) or {}
        c.closed(p, art, "artifact")
        c.lines(f"{p}.names", art.get("names", []), "ssh_pattern")
        # issue #14 (I14:r1): ssh_sudo lines follow the ssh-sudo parser's stricter line rule
        kind = "ssh_sudo_comment" if name == "ssh_sudo" else "comment"
        c.lines(f"{p}.comment_before", art.get("comment_before", []), kind)
        if name == "server_groups" and art.get("comment_before"):
            # B6:c1b - in Markdown a '#' line is a heading (a new group or host section), never inert
            c.add(f"{p}.comment_before", "comment", "must be empty for the server_groups artifact")
    lock = c.mapping(f"{path}.lock", h.get("lock"), nullable=True)
    if lock is not None:
        c.closed(f"{path}.lock", lock, "lock")
        c.one_of(f"{path}.lock.state", lock.get("state"), LOCK_STATES)
        c.texts(f"{path}.lock", lock, ("unlocked_for", "unlocked_by_text", "unlocked_at"))
        c.json_values(f"{path}.lock.extra", lock.get("extra", {}), "registry_value")
        c.lines(f"{path}.lock.extra_order", lock.get("extra_order", []), "attribute_key")
        c.registry_keys(f"{path}.lock.extra", lock.get("extra"), v.RESERVED_EXTRA_KEYS)
    for fact in ("hardware", "os"):
        obj = c.mapping(f"{path}.{fact}", h.get(fact), nullable=True)
        if obj is not None:
            c.closed(f"{path}.{fact}", obj, fact)
            c.leaves(
                f"{path}.{fact}", {k: x for k, x in obj.items() if k not in ("attributes", "sources")}, "text"
            )
            c.json_values(f"{path}.{fact}.attributes", obj.get("attributes", {}))
            c.sources(f"{path}.{fact}.sources", obj.get("sources", {}))
    for i, vol in enumerate(c.items(f"{path}.storage", h.get("storage", []))):
        vol = c.mapping(f"{path}.storage[{i}]", vol) or {}
        c.closed(f"{path}.storage[{i}]", vol, "storage")
        c.leaves(f"{path}.storage[{i}]", {k: x for k, x in vol.items() if k != "sources"}, "text")
        c.sources(f"{path}.storage[{i}].sources", vol.get("sources", {}))
    names: set = set()
    for i, disk in enumerate(c.items(f"{path}.disks", h.get("disks", []))):
        _check_disk(c, f"{path}.disks[{i}]", disk)
        name = disk.get("name") if isinstance(disk, dict) else None
        if isinstance(name, str):
            if name in names:  # table disk: a device name is unique per host
                c.add(f"{path}.disks[{i}].name", "duplicate", "a device name appears twice")
            names.add(name)
    llm = c.mapping(f"{path}.llm", h.get("llm"), nullable=True)
    if llm is not None:
        c.closed(f"{path}.llm", llm, "llm")
        c.kind(f"{path}.llm.record_name", "record_name", llm.get("record_name"), nullable=False)
        _check_tags(c, f"{path}.llm", llm)
    row = c.mapping(f"{path}.vault_row", h.get("vault_row"), nullable=True)
    if row is not None:
        c.closed(f"{path}.vault_row", row, "vault_row")
        cells = c.mapping(f"{path}.vault_row.cells", row.get("cells", {})) or {}
        for col, cell in cells.items():
            c.kind(f"{path}.vault_row.cells", "text", col, nullable=False)
            c.kind(f"{path}.vault_row.cells.{col}", "markdown_cell", cell)
    for key, keyset, required in (
        ("doc_links", "doc_link", ("kind", "target")),
        ("events", "event", ("kind",)),
    ):
        for i, item in enumerate(c.items(f"{path}.{key}", h.get(key, []))):
            obj = c.mapping(f"{path}.{key}[{i}]", item)
            c.closed(f"{path}.{key}[{i}]", obj, keyset, required)
            obj = obj or {}
            c.leaves(f"{path}.{key}[{i}]", {k: x for k, x in obj.items() if k != "detail"}, "text")
            if "detail" in obj:  # B11-D1: event details (llm-history notes) take up to NOTE_MAX characters
                c.leaves(f"{path}.{key}[{i}].detail", obj["detail"], "note")
    c.json_values(f"{path}.attributes", h.get("attributes", {}))
    c.sources(f"{path}.sources", h.get("sources", {}))


def _check_disk(c: _Checker, path: str, disk: object) -> None:
    """P2-D8: one physical disk - closed keys, text columns, size_bytes a positive integer, kind one of
    DISK_KINDS, rotational a boolean (each may be null), ord an integer."""
    disk = c.mapping(path, disk) or {}
    c.closed(path, disk, "disk")
    c.texts(path, disk, ("name", "model", "transport"))
    size = disk.get("size_bytes")
    if size is not None and (not isinstance(size, int) or isinstance(size, bool) or size <= 0):
        c.add(f"{path}.size_bytes", "structure", "must be a positive integer")
    c.one_of(f"{path}.kind", disk.get("kind"), DISK_KINDS, nullable=True)
    if disk.get("rotational") is not None and not isinstance(disk["rotational"], bool):
        c.add(f"{path}.rotational", "structure", "must be a boolean")
    order = disk.get("ord")
    if order is not None and (not isinstance(order, int) or isinstance(order, bool)):
        c.add(f"{path}.ord", "structure", "must be an integer")
    c.json_values(f"{path}.attributes", disk.get("attributes", {}))
    c.sources(f"{path}.sources", disk.get("sources", {}))


def validate(doc: object) -> list[Issue]:
    """All problems of DOC as [Issue(path, kind, reason)]; [] = valid."""
    c = _Checker()
    if not isinstance(doc, dict):
        c.add("$", "structure", "a snapshot must be an object")
        return c.issues
    c.closed("$", doc, "top")
    if doc.get("format") != FORMAT:
        c.add("$.format", "format", f"must be {FORMAT}")
    settings = c.mapping("$.settings", doc.get("settings")) or {}
    if settings.get("lock.default_state") != "LOCKED":
        c.add("$.settings", "settings", "lock.default_state must be LOCKED")
    for i, t in enumerate(c.items("$.artifact_texts", doc.get("artifact_texts"))):
        if c.mapping(f"$.artifact_texts[{i}]", t) is not None:
            c.closed(f"$.artifact_texts[{i}]", t, "artifact_text")
            _check_artifact_text(c, f"$.artifact_texts[{i}]", t)
    entity_types = set()
    for i, et in enumerate(c.items("$.entity_types", doc.get("entity_types"))):
        p = f"$.entity_types[{i}]"
        et = c.mapping(p, et) or {}
        c.closed(p, et, "entity_type")
        if c.kind(f"{p}.name", "host_name", et.get("name"), nullable=False):
            entity_types.add(et["name"])
        c.texts(p, et, ("applies_to", "description"))
        c.lines(f"{p}.required_facts", et.get("required_facts", []), "text")
    groups = set()
    for i, g in enumerate(c.items("$.groups", doc.get("groups"))):
        g = c.mapping(f"$.groups[{i}]", g)
        if g is not None:
            _check_group(c, f"$.groups[{i}]", g)
            if isinstance(g.get("name"), str):
                if g["name"] in groups:
                    c.add(f"$.groups[{i}].name", "unique", "duplicate group name")
                groups.add(g["name"])
    names: set = set()
    host_names: set = set()  # B7:i1 - services and lanes reference a host by its NAME (never an alias)
    for i, h in enumerate(c.items("$.hosts", doc.get("hosts"))):
        h = c.mapping(f"$.hosts[{i}]", h)
        if h is None:
            continue
        _check_host(c, f"$.hosts[{i}]", h, groups, entity_types)
        if isinstance(h.get("name"), str):
            host_names.add(h["name"])
        own = [h.get("name"), *(h.get("aliases") or [])]
        for j, n in enumerate(own):
            if isinstance(n, str) and n in names:
                c.add(
                    f"$.hosts[{i}].name" if j == 0 else f"$.hosts[{i}].aliases[{j - 1}]",
                    "unique",
                    "name taken",
                )
            names.add(n)
    for i, s in enumerate(c.items("$.services", doc.get("services"))):
        p = f"$.services[{i}]"
        s = c.mapping(p, s) or {}
        c.closed(p, s, "service", ("kind",))
        c.kind(f"{p}.name", "host_name", s.get("name"), nullable=False)
        if s.get("host") is not None and s.get("host") not in host_names:
            c.add(f"{p}.host", "reference", "unknown host (a host name, not an alias)")
        c.leaves(p, {k: x for k, x in s.items() if k not in ("name", "attributes", "sources")}, "text")
        c.json_values(f"{p}.attributes", s.get("attributes", {}))
        c.sources(f"{p}.sources", s.get("sources", {}))
    for i, e in enumerate(c.items("$.lock_exceptions", doc.get("lock_exceptions"))):
        p = f"$.lock_exceptions[{i}]"
        e = c.mapping(p, e) or {}
        c.closed(p, e, "exception")
        c.kind(f"{p}.id", "exception_id", e.get("id"), nullable=False)
        c.json_values(f"{p}.fields", e.get("fields", {}), "registry_value")
        c.lines(f"{p}.field_order", e.get("field_order", []), "attribute_key")
        c.registry_keys(f"{p}.fields", e.get("fields"), v.RESERVED_EXCEPTION_KEYS)
        for j, lane in enumerate(c.items(f"{p}.lanes", e.get("lanes", []))):
            lp = f"{p}.lanes[{j}]"
            lane = c.mapping(lp, lane) or {}
            c.closed(lp, lane, "lane", ("keys",))
            c.kind(f"{lp}.lane", "attribute_key", lane.get("lane"), nullable=False)
            if lane.get("host") not in host_names:
                c.add(f"{lp}.host", "reference", "unknown host (a host name, not an alias)")
            if lane.get("keys") is not None:
                c.lines(f"{lp}.keys", lane["keys"], "attribute_key")
    for i, a in enumerate(c.items("$.lock_audit", doc.get("lock_audit"))):
        p = f"$.lock_audit[{i}]"
        a = c.mapping(p, a) or {}
        c.closed(p, a, "audit")
        for key, item in (c.mapping(f"{p}.line", a.get("line", {})) or {}).items():  # B16-D1 (b)
            kind = "text" if key in AUDIT_IDENTIFIER_KEYS else "journal_text"
            c.leaves(f"{p}.line.{key}", item, kind)
        c.lines(f"{p}.key_order", a.get("key_order", []), "text")
        c.one_of(f"{p}.source", a.get("source"), AUDIT_SOURCES)
        c.kind(f"{p}.natural_key", "text", a.get("natural_key"), nullable=False)
    _check_secrets(c, "$", doc)
    return c.issues
