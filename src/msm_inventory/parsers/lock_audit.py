"""server-lock audit.log parser (plan 0 fact 2, 1.2 lock_audit, 1.7 r8/r9). Stdlib only.

JSONL: one JSON object per line, keys in the order written; `ts` and `action` are required strings. Each
line becomes an AuditLine with its 1-based line number, the parsed line, its key order and its natural key
sha256(canonical JSON) + ':' + n, where canonical JSON = json.dumps(line, sort_keys=True,
separators=(',', ':'), ensure_ascii=False) encoded as UTF-8 and n counts identical lines (1-based) - the
lock_audit primary key (plan 1.2). `known_hosts` (name or alias -> host name) resolves `host`; a line whose
host is unknown keeps `host_text` and gets host None (stored with host_id NULL). Blank or malformed lines ->
ParseError (never the line's text).
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from dataclasses import dataclass

from msm_inventory.parsers.errors import ParseError, finite_float, refuse_constant

__all__ = ["COLUMN_KEYS", "IDENTIFIER_KEYS", "AuditLine", "canonical", "natural_key", "parse"]

# audit line key -> lock_audit column; every other key goes to `details`.
COLUMN_KEYS = {
    "ts": "ts_text",
    "action": "action",
    "host": "host_text",
    "by": "by_user",
    "task": "task",
    "authorization": "authorization_text",
    "previous_state": "previous_state",
    "previous_task": "previous_task",
    "exception_id": "exception_id",
}
# B16-D1 (b): keys whose values are identifiers (single-line text). Every other string value of a line (task,
# authorization, previous_task, details) is journal free text that may hold a line feed - kept as data (the
# line itself is one JSON line, the newline JSON-escaped); validate.check_journal_text.
IDENTIFIER_KEYS = frozenset({"ts", "action", "host", "by", "previous_state", "exception_id"})


MAX_DEPTH = 64  # audit lines are flat; the cap keeps json.dumps / the DB away from interpreter stack limits


def _too_deep(value, limit: int = MAX_DEPTH) -> bool:
    """True when VALUE nests more than LIMIT containers (iterative: no recursion of its own)."""
    stack = [(value, 1)]
    while stack:
        item, depth = stack.pop()
        if isinstance(item, dict | list):
            if depth > limit:
                return True
            children = item.values() if isinstance(item, dict) else item
            stack.extend((c, depth + 1) for c in children if isinstance(c, dict | list))
    return False


def canonical(line: dict) -> str:
    return json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def natural_key(line: dict, n: int) -> str:
    return hashlib.sha256(canonical(line).encode("utf-8")).hexdigest() + f":{n}"


@dataclass(frozen=True)
class AuditLine:
    line_no: int
    line: dict
    key_order: list
    natural_key: str
    host_text: str | None
    host: str | None

    def columns(self) -> dict:
        """lock_audit column values (without seq, host_id and source)."""
        cols = {col: self.line.get(key) for key, col in COLUMN_KEYS.items()}
        cols["details"] = {k: v for k, v in self.line.items() if k not in COLUMN_KEYS}
        cols["key_order"] = list(self.key_order)
        cols["natural_key"] = self.natural_key
        return cols


def _object_pairs(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("duplicate key")
    return dict(pairs)


def parse(text: str, known_hosts: Mapping[str, str] | None = None) -> list[AuditLine]:
    rows = text.split("\n")
    if rows and rows[-1] == "":
        rows.pop()
    seen: dict[str, int] = {}
    out: list[AuditLine] = []
    for line_no, raw in enumerate(rows, 1):
        if raw.strip() == "":
            raise ParseError(line_no, "blank audit line")
        try:
            line = json.loads(
                raw, object_pairs_hook=_object_pairs, parse_constant=refuse_constant, parse_float=finite_float
            )
        except (ValueError, RecursionError):
            raise ParseError(line_no, "audit line is not valid JSON") from None
        if not isinstance(line, dict):
            raise ParseError(line_no, "audit line is not a JSON object")
        if _too_deep(line):
            raise ParseError(line_no, f"audit line nests deeper than {MAX_DEPTH} levels")
        for key in ("ts", "action"):
            if not isinstance(line.get(key), str) or line[key] == "":
                raise ParseError(line_no, f"audit line needs a non-empty string {key!r}")
        host_text = line.get("host")
        if host_text is not None and not isinstance(host_text, str):
            raise ParseError(line_no, "audit line 'host' must be a string")
        canon = canonical(line)
        try:
            canon.encode("utf-8")
        except UnicodeEncodeError:
            raise ParseError(line_no, "audit line is not encodable as UTF-8") from None
        seen[canon] = seen.get(canon, 0) + 1
        host = known_hosts.get(host_text) if known_hosts is not None and host_text is not None else None
        out.append(AuditLine(line_no, line, list(line), natural_key(line, seen[canon]), host_text, host))
    return out
