"""server-lock registry generator (plan 1.7 rules 2, 3, 7; 1.5 "registry value"; 2.1 T26). Stdlib only.

render_lock_registry(snapshot) -> text: server-lock's dump() byte for byte (layout: parsers/lock_registry).
  Header slot lines, `version: 1`, `default_state: "LOCKED"`, blank, `hosts:`. Hosts = every host with a
  lock_registry artifact entry, in entry sort_order: name, aliases, ip (primary interface), group, state,
  unlocked_for, unlocked_by_text, unlocked_at, then lock.extra in extra_order. Blank, exceptions_comment slot
  lines, `exceptions:` (id, then fields in field_order; exception sort_order). Values json.dumps(ensure_ascii=
  False); final newline. No host -> `hosts: []`; no exception -> no exceptions section (and no comment).
merge_lock_states(local, db, pending) -> {name: lock}: LOCKED wins (rule 3) - pending relock -> LOCKED; local
  LOCKED -> LOCKED; local UNLOCKED + DB LOCKED -> LOCKED; both UNLOCKED with the same NON-BLANK string
  unlocked_for and the same aliases and ip (B10:m1, m2: an identity change relocks) -> UNLOCKED with the LOCAL
  values; any other mismatch -> LOCKED; absent locally -> LOCKED.
write_lock_registry(lock_dir, snapshot, pending, allowed_removals, renames, state_dir=..., live=False):
  holds fcntl.flock(<lock_dir>/.lock, LOCK_EX) (the one mutex of rule 2), re-reads <lock_dir>/registry.yaml
  inside it, merges, checks the floors (rule 7: every name of the current file is in the output unless it is
  in allowed_removals or a key of renames; names new to the file are LOCKED; default_state LOCKED), renders,
  re-parses with parsers.lock_registry (structure must be equal) and writes with atomic.write. The flock is
  polled (LOCK_NB) until lock_timeout seconds (B10:m3); the .lock path passes safety.check_write_target first.
Every refusal is a RenderError (I/O and atomic-write refusals included) and nothing is written; only a
live-path block stays safety.LiveWriteBlocked (CLI exit 97).
ONLY write_lock_registry writes the registry: render_lock_registry renders the snapshot as stored (no merge,
no floors) for golden and compare code (B10:m2). Keys of lock.extra and exception fields must be attribute
keys that are not registry words (validate.check_registry_key, B10:k1); states are LOCKED/UNLOCKED only;
names, aliases and ips are unique across entries.
"""

from __future__ import annotations

import fcntl
import json
import os
import time
from collections.abc import Iterable, Mapping

from msm_inventory import atomic, safety
from msm_inventory import validate as v
from msm_inventory.generators import RenderError
from msm_inventory.parsers import lock_registry as parser
from msm_inventory.parsers.errors import ParseError

__all__ = ["merge_lock_states", "render_lock_registry", "write_lock_registry"]

LOCKED = {"state": "LOCKED", "unlocked_for": None, "unlocked_by_text": None, "unlocked_at": None}


def _texts(snapshot: dict, slot: str) -> list[str]:
    for t in snapshot.get("artifact_texts") or []:
        if t.get("artifact") == "lock_registry" and t.get("slot") == slot:
            lines = t["body"].split("\n") if t.get("body") else []
            try:
                v.check_artifact_text("lock_registry", slot, lines)
            except v.ValidationError as exc:
                raise RenderError(f"lock_registry.{slot}: {exc.reason}") from None
            return lines
    return []


def _value(where: str, value: object) -> str:
    try:
        v.check_registry_value(value)
    except v.ValidationError as exc:
        raise RenderError(f"{where}: {exc.reason}") from None
    return json.dumps(value, ensure_ascii=False)


def _ip(host: dict) -> str | None:
    with_ip = [n for n in host.get("interfaces") or [] if n.get("ip")]
    primary = [n for n in with_ip if n.get("is_primary")]
    return (primary or with_ip or [{"ip": None}])[0]["ip"]


def _entries(snapshot: dict) -> list[dict]:
    """[{name, aliases, ip, group, state, ..., extra keys}] - the registry hosts in entry order."""
    rows = []
    for h in snapshot.get("hosts") or []:
        entry = (h.get("artifacts") or {}).get("lock_registry")
        if entry is None:
            continue
        lock = h.get("lock") or LOCKED
        row = {
            "name": h["name"],
            "aliases": list(h.get("aliases") or []),
            "ip": _ip(h),
            "group": h.get("group"),
            **{k: lock.get(k) for k in parser.LOCK_FIELDS},
        }
        extra = lock.get("extra") or {}
        order = list(lock.get("extra_order") or []) + [
            k for k in extra if k not in (lock.get("extra_order") or [])
        ]
        for k in order:
            try:
                v.check_registry_key(k, "extra")
            except v.ValidationError as exc:
                raise RenderError(f"lock extra key: {exc.reason}") from None
            if k in row or k not in extra:
                raise RenderError("lock extra keys must be new and listed once")
            row[k] = extra[k]
        rows.append((entry.get("sort_order", 0), h["name"], row))
    return [r for _s, _n, r in sorted(rows, key=lambda x: (x[0], x[1]))]


def _check_settings(snapshot: dict) -> None:
    settings = snapshot.get("settings") or {}
    if settings.get("lock.default_state", "LOCKED") != "LOCKED":
        raise RenderError("lock.default_state must be LOCKED")
    if settings.get("lock.version", 1) != 1:
        raise RenderError("lock.version must be 1")


def _render(snapshot: dict, hosts: list[dict]) -> str:
    _check_settings(snapshot)
    out = [*_texts(snapshot, "header"), "version: 1", 'default_state: "LOCKED"', ""]
    out.append("hosts:" if hosts else "hosts: []")
    seen: set[str] = set()
    for row in hosts:
        try:
            v.check_host_name(row["name"])
        except v.ValidationError as exc:
            raise RenderError(f"host name: {exc.reason}") from None
        if row.get("state") not in ("LOCKED", "UNLOCKED"):
            raise RenderError("host state must be LOCKED or UNLOCKED")
        idents = [row["name"], *(row.get("aliases") or []), *([row["ip"]] if row.get("ip") else [])]
        if seen & set(idents) or len(set(idents)) != len(idents):
            raise RenderError("a name, alias or ip is used by two registry entries")
        seen.update(idents)
        for i, (k, val) in enumerate(row.items()):
            out.append(f"{'  - ' if i == 0 else '    '}{k}: {_value('host ' + k, val)}")
    excs = sorted(snapshot.get("lock_exceptions") or [], key=lambda e: (e.get("sort_order", 0), e["id"]))
    if excs:  # the parser takes the comment only directly before a block `exceptions:`
        out += ["", *_texts(snapshot, "exceptions_comment"), "exceptions:"]
    for e in excs:
        fields = e.get("fields") or {}
        order = list(e.get("field_order") or []) + [
            k for k in fields if k not in (e.get("field_order") or [])
        ]
        out.append(f"  - id: {_value('exception id', e['id'])}")
        for k in order:
            try:
                v.check_registry_key(k, "exception")
            except v.ValidationError as exc:
                raise RenderError(f"exception field key: {exc.reason}") from None
            if k not in fields:
                raise RenderError("exception field_order must list each field key once")
            out.append(f"    {k}: {_value('exception field', fields[k])}")
    text = "\n".join(out) + "\n"
    _reparse(text, out, hosts, excs, snapshot)
    return text


def _reparse(text: str, lines: list[str], hosts: list[dict], excs: list[dict], snapshot: dict) -> None:
    try:
        reg = parser.parse(text)
    except ParseError as exc:
        raise RenderError(f"output does not re-parse (line {exc.line_no})") from None
    want_excs = [{"id": e["id"], **(e.get("fields") or {})} for e in excs]
    if (
        reg.hosts != hosts
        or reg.exceptions != want_excs
        or reg.header != _texts(snapshot, "header")
        or reg.exceptions_comment != (_texts(snapshot, "exceptions_comment") if excs else [])
        or [list(h) for h in reg.hosts] != [list(h) for h in hosts]
    ):
        raise RenderError("output re-parses to a different structure")


def render_lock_registry(snapshot: dict) -> str:
    """The registry text of SNAPSHOT exactly as stored (no merge, no floors)."""
    return _render(snapshot, _entries(snapshot))


def merge_lock_states(
    local: Mapping[str, Mapping], db: Mapping[str, Mapping], pending: Iterable[str] = ()
) -> dict[str, dict]:
    """{name: {state, unlocked_for, unlocked_by_text, unlocked_at}} for every DB name (plan 1.7 rule 3)."""
    pending = set(pending)
    every = "*" in pending  # B13:r1: a queued relock --all makes every host pending
    out = {}
    for name, d in db.items():
        loc = local.get(name)
        task = None if loc is None else loc.get("unlocked_for")
        if (
            not every
            and name not in pending
            and loc is not None
            and loc.get("state") == "UNLOCKED"
            and d.get("state") == "UNLOCKED"
            and isinstance(task, str)
            and task.strip() != ""
            and task == d.get("unlocked_for")
            and loc.get("aliases") == d.get("aliases")
            and loc.get("ip") == d.get("ip")
        ):
            out[name] = {k: loc.get(k) for k in parser.LOCK_FIELDS}
        else:
            out[name] = dict(LOCKED)
    return out


def _acquire(fd: int, timeout: float) -> None:
    deadline = time.monotonic() + timeout
    while True:
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            return
        except BlockingIOError:
            if time.monotonic() >= deadline:
                raise RenderError(f"the registry lock is held by another process ({timeout:g} s)") from None
            time.sleep(0.05)


def write_lock_registry(
    lock_dir: str | os.PathLike,
    snapshot: dict,
    pending: Iterable[str] = (),
    allowed_removals: Iterable[str] = (),
    renames: Mapping[str, str] | None = None,
    *,
    state_dir: str | os.PathLike | None,
    live: bool = False,
    lock_timeout: float = 30.0,
) -> str:
    """Merge + floors + render + re-parse + atomic write under the registry flock. 'written' | 'unchanged'."""
    _check_settings(snapshot)
    lock_dir = os.fspath(lock_dir)
    target = os.path.join(lock_dir, "registry.yaml")
    lock_path = os.path.join(lock_dir, ".lock")
    safety.check_write_target(lock_path, live=live)
    try:
        fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    except safety.LiveWriteBlocked:
        raise
    except OSError as exc:
        raise RenderError(f"cannot open the registry lock ({exc.strerror})") from None
    try:
        _acquire(fd, lock_timeout)
        return _write_locked(target, snapshot, pending, allowed_removals, renames, state_dir, live)
    finally:
        os.close(fd)  # releases the flock


def _write_locked(target, snapshot, pending, allowed_removals, renames, state_dir, live) -> str:
    local: dict[str, dict] = {}
    try:
        if os.path.lexists(target):
            with open(target, encoding="utf-8") as fh:
                current = fh.read()
            try:
                local = {h["name"]: h for h in parser.parse(current).hosts}
            except ParseError as exc:
                raise RenderError(f"the current registry does not parse (line {exc.line_no})") from None
        hosts = _entries(snapshot)
        merged = merge_lock_states(local, {h["name"]: h for h in hosts}, pending)
        for h in hosts:
            h.update(merged[h["name"]])
        names = {h["name"] for h in hosts}
        missing = set(local) - names - set(allowed_removals) - set(renames or {})
        if missing:
            raise RenderError(f"{len(missing)} name(s) of the current registry missing from the output")
        if any(h["state"] != "LOCKED" for h in hosts if h["name"] not in local):
            raise RenderError("a name new to the registry must be LOCKED")
        text = _render(snapshot, hosts)
        return atomic.write(target, text, state_dir=state_dir, artifact="lock_registry", live=live)
    except safety.LiveWriteBlocked:
        raise
    except (OSError, UnicodeDecodeError, atomic.AtomicWriteError) as exc:
        raise RenderError(f"registry write refused ({type(exc).__name__})") from None
