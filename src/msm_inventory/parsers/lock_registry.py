"""server-lock registry.yaml parser (plan 0 fact 1, 1.5 "registry value", 1.7). Stdlib only.

A restricted loader with the semantics of server-lock's own one: from every line the text starting at the
first ' #' is cut off (so a value that contains ' #' breaks the JSON and fails closed), every value is ONE
JSON document after 'key: '. Layout (server-lock dump()):

    <header comment lines>          -> Registry.header
    [<blank>...]                    -> trailing "" entries of Registry.header (B16-D1 (c): server-lock's
                                       dump() writes HEADER, which ends in a newline: one blank line follows)
    version: 1
    default_state: "LOCKED"
    <blank>
    hosts:
      - name: <json>                -> one host; keys in file order (HOST_FIELDS, then extra keys)
        <key>: <json>
    <blank>
    <comment lines>                 -> Registry.exceptions_comment
    exceptions:
      - id: <json>                  -> one exception; keys in file order
        <key>: <json>

Comment lines are allowed only as the header and directly before `exceptions:` (anything else would be lost by
a regeneration). `version` must be 1 and `default_state` "LOCKED" (D3). ParseError never contains a value.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

from msm_inventory.parsers.errors import ParseError, finite_float, refuse_constant

__all__ = [
    "HOST_FIELDS",
    "LOCK_FIELDS",
    "Registry",
    "exception_record",
    "host_lock",
    "parse",
    "strip_comment",
]

HOST_FIELDS = ("name", "aliases", "ip", "group", "state", "unlocked_for", "unlocked_by_text", "unlocked_at")
LOCK_FIELDS = ("state", "unlocked_for", "unlocked_by_text", "unlocked_at")
_TOP = re.compile(r"([a-z_][a-z0-9_]*):(?: (.*))?")
_ITEM = re.compile(r"  - ([A-Za-z_][A-Za-z0-9_]*): (.*)")
_CONT = re.compile(r"    ([A-Za-z_][A-Za-z0-9_]*): (.*)")


@dataclass
class Registry:
    header: list[str] = field(default_factory=list)
    version: int | None = None
    default_state: str | None = None
    hosts: list[dict] = field(default_factory=list)
    exceptions_comment: list[str] = field(default_factory=list)
    exceptions: list[dict] = field(default_factory=list)


def strip_comment(line: str) -> str:
    """server-lock's loader rule: drop everything from the first ' #'."""
    cut = line.find(" #")
    return line if cut < 0 else line[:cut]


def _value(raw: str, line_no: int):
    try:
        return json.loads(raw, parse_constant=refuse_constant, parse_float=finite_float)
    except (ValueError, RecursionError):
        raise ParseError(line_no, "value is not valid JSON (a ' #' inside a value truncates it)") from None


def parse(text: str) -> Registry:
    reg = Registry()
    section: str | None = None  # None (top level), "hosts", "exceptions"
    current: dict | None = None
    seen_top: set[str] = set()
    pending_comments: list[str] = []
    in_header = True
    for line_no, raw in enumerate(text.split("\n"), 1):
        if raw.startswith("#"):
            if in_header and (not reg.header or reg.header[-1] != ""):
                reg.header.append(raw)
            else:
                in_header = False
                pending_comments.append(raw)
            continue
        if in_header and raw == "" and reg.header:  # the blank line(s) after the header are part of it
            reg.header.append("")
            continue
        in_header = False
        line = strip_comment(raw)
        if line.strip() == "":
            if raw.strip() != "":
                raise ParseError(line_no, "line is empty after ' #' stripping")
            if pending_comments:
                raise ParseError(line_no, "comment line outside the header and the exceptions comment")
            continue
        if pending_comments and line != "exceptions:":
            raise ParseError(line_no - 1, "comment line outside the header and the exceptions comment")
        if line.startswith("  - "):
            m = _ITEM.fullmatch(line)
            if section is None or not m:
                raise ParseError(line_no, "list item outside hosts/exceptions or not '  - key: value'")
            first = "name" if section == "hosts" else "id"
            if m.group(1) != first:
                raise ParseError(line_no, f"a {section} item must start with '{first}'")
            current = {first: _value(m.group(2), line_no)}
            (reg.hosts if section == "hosts" else reg.exceptions).append(current)
            continue
        if line.startswith(" "):
            m = _CONT.fullmatch(line)
            if current is None or not m:
                raise ParseError(line_no, "expected '    key: value' inside a list item (4-space indent)")
            if m.group(1) in current:
                raise ParseError(line_no, "duplicate key in a list item")
            current[m.group(1)] = _value(m.group(2), line_no)
            continue
        m = _TOP.fullmatch(line)
        if not m:
            raise ParseError(line_no, "expected 'key: value' at the top level")
        key, raw_value = m.group(1), m.group(2)
        if key in seen_top:
            raise ParseError(line_no, "duplicate top-level key")
        seen_top.add(key)
        current = None
        if key in ("hosts", "exceptions"):
            if key == "exceptions":
                reg.exceptions_comment, pending_comments = pending_comments, []
            section = key
            if raw_value is not None and _value(raw_value, line_no) != []:
                raise ParseError(line_no, f"inline {key} must be []")
            continue
        section = None
        if key == "version":
            if _value(raw_value or "", line_no) != 1 or raw_value.strip() != "1":
                raise ParseError(line_no, "version must be 1")
            reg.version = 1
        elif key == "default_state":
            if _value(raw_value or "", line_no) != "LOCKED":
                raise ParseError(line_no, "default_state must be LOCKED")
            reg.default_state = "LOCKED"
        else:
            raise ParseError(line_no, "unknown top-level key")
    last = len(text.split("\n"))
    if pending_comments:
        raise ParseError(last, "comment line outside the header and the exceptions comment")
    for key in ("version", "default_state", "hosts"):
        if key not in seen_top:
            raise ParseError(last, f"missing top-level key {key}")
    return reg


def host_lock(host: dict) -> dict:
    """The snapshot `lock` of a parsed host (no lock_seq): the HOST_FIELDS lock part + extra keys in order."""
    extra_order = [k for k in host if k not in HOST_FIELDS]
    return {
        **{k: host.get(k) for k in LOCK_FIELDS},
        "extra": {k: host[k] for k in extra_order},
        "extra_order": extra_order,
    }


def exception_record(exc: dict) -> dict:
    """{id, fields, field_order} of a parsed exception (keys after `id`, file order)."""
    fields = {k: v for k, v in exc.items() if k != "id"}
    return {"id": exc["id"], "fields": fields, "field_order": list(fields)}
