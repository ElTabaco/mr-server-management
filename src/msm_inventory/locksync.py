"""inventory lock sync / audit-reconcile (plan 1.7 rules 6, 9, 10; c2-e2; T33B). Stdlib only.

sync(ctx), in this order (rule 6; any Offline -> exit 4 at once, what is done stays done):
  (a) pending purge: when <state_dir>/pending-purge.json ({"terms": [...]}, written by the delete flow with
      the name, aliases and former names - B10:n1) exists, finish rule 10 steps 4-7 (complete_purge);
  (b) replay the offline relock queue in qseq order (lockops.replay_queue; a 404 host-not-found drops the
      entry with the name-free notice `dropped queued relock qseq=<n> (host deleted)`; other errors keep it);
  (c) push the audit.log lines after the cursor (push_audit; a cursor mismatch pushes NOTHING and makes the
      exit code 1 - `audit-cursor-mismatch`; without a cursor - the first sync after the switch - the cursor
      is set to EOF when migration.switched is true and the database holds every complete line, else nothing
      is pushed, no cursor is written and the exit code is 1 with the reason and the audit-reconcile remedy);
  (d) every host UNLOCKED in the database whose local entry is not UNLOCKED for the same task (LOCKED,
      absent, other task) -> API relock by "lock-sync" (LOCKED wins);
  (e) regen.after_write: all 5 artifacts (registry merged under the flock, rule 3).
  stdout: `purge: none|completed|incomplete`, `queue replayed: N`, `pushed: N`, `relocked in the database: N`;
  exit 0, or 1 when a step could not finish (cursor, purge, regeneration).
Audit cursor (rule 9): <state_dir>/audit-cursor.json {dev, ino, offset, prefix_sha256} (0600). The push reads
  audit.log under the registry flock and sends only COMPLETE lines after `offset`, in order, in batches of at
  most PUSH_BATCH; the cursor advances after each acknowledged batch. Natural keys = sha256(canonical line) +
  ":" + n, n counting identical lines from the start of the file (parsers.lock_audit). Mismatch = another
  inode or device, a file shorter than offset, or a prefix hash that differs.
audit_reconcile(ctx, apply): lines whose natural key the database lacks (POST /v1/lock/audit/known) are
  pushed only if their host (name or alias) exists in the database or the line has no host; the others are
  counted as skipped (a deleted host never comes back); then cursor = EOF. Without --apply: counts only.
complete_purge (rule 10 steps 4-7; B11:b1, B10:n1): under the flock, audit.log is rewritten (atomic, no
  backup) without the lines whose `host` or `aliases` hold a term, and every other string leaf that names a
  term (a whole word) gets the placeholder `removed-host` (another host's task text, the nested `fields` of
  an exception line) - the database does the same (B10-D1/D3); the cursor moves to the new EOF; queue entries
  of a term are dropped (notice without the name); (5) generate all --live with allowed_removals = terms
  (needs allow_live_write); (6) artifact backups (state_dir/backups/**) naming a term are deleted and the
  offline cache is refreshed; the pre-switch copy is never touched - only `pre-switch copy retains mentions
  in <n> files (docs/decommission.md)`; (7) API mentions of every term = [] and the local scan (registry,
  audit.log, the 5 artifacts, queue, cache, backups) = 0 -> pending-purge.json is removed; otherwise it stays
  (exit 1, the file and line of a local mention are reported, never the term) and the next sync retries.
  Owner prose in Server-Groups.md that names the host is a local mention too: the owner removes it.
"""

from __future__ import annotations

import contextlib
import hashlib
import json
import os
import re
import time
import urllib.parse
from collections.abc import Iterable

from msm_inventory import atomic, lockops, offline, regen
from msm_inventory import client as api_client
from msm_inventory.parsers import ParseError, lock_audit

__all__ = ["CURSOR", "PENDING", "PLACEHOLDER", "SyncError", "audit_reconcile", "complete_purge"]
__all__ += ["local_mentions", "push_audit", "sync"]

CURSOR = "audit-cursor.json"
PENDING = "pending-purge.json"
PENDING_RENAME = "pending-rename.json"  # B14:h2: {old, new, aliases} of a rename whose answer may be lost
PLACEHOLDER = "removed-host"
PUSH_BATCH = 1000
KNOWN_BATCH = 5000
EXIT_OK, EXIT_ERROR = 0, 1


class SyncError(Exception):
    """A sync step could not finish (exit 1). Messages never carry a host name or a line."""


# ------------------------------------------------------------------------------------------------ audit.log


def _read_audit(paths: lockops.Paths) -> tuple[bytes, os.stat_result | None]:
    try:
        with open(paths.audit, "rb") as fh:
            return fh.read(), os.fstat(fh.fileno())
    except FileNotFoundError:
        return b"", None


def _complete(data: bytes) -> bytes:
    end = data.rfind(b"\n")
    return data[: end + 1] if end >= 0 else b""


def _entries(data: bytes) -> list[tuple[int, dict, str]]:
    """(end offset, line, natural key) of every complete line."""
    body = _complete(data)
    try:
        parsed = lock_audit.parse(body.decode("utf-8"))
    except ParseError as exc:
        raise SyncError(f"audit.log does not parse (line {exc.line_no})") from None
    except UnicodeDecodeError:
        raise SyncError("audit.log is not UTF-8") from None
    ends, pos = [], 0
    while True:
        nxt = body.find(b"\n", pos)
        if nxt < 0:
            break
        ends.append(nxt + 1)
        pos = nxt + 1
    return [(end, a.line, a.natural_key) for end, a in zip(ends, parsed, strict=True)]


def _cursor_path(ctx) -> str:
    if not ctx.config.state_dir:
        raise SyncError("sync needs a state_dir in the config")
    return os.path.join(ctx.config.state_dir, CURSOR)


def _read_cursor(ctx) -> dict | None:
    try:
        with open(_cursor_path(ctx), encoding="utf-8") as fh:
            cur = json.load(fh)
    except FileNotFoundError:
        return None
    except (OSError, ValueError):
        raise SyncError("audit-cursor-mismatch: the cursor file cannot be read") from None
    keys = ("dev", "ino", "offset", "prefix_sha256")
    if not isinstance(cur, dict) or any(k not in cur for k in keys):
        raise SyncError("audit-cursor-mismatch: the cursor file is malformed")
    return cur


def _write_cursor(ctx, st: os.stat_result | None, data: bytes, offset: int) -> None:
    cur = {
        "dev": st.st_dev if st else 0,
        "ino": st.st_ino if st else 0,
        "offset": offset,
        "prefix_sha256": hashlib.sha256(data[:offset]).hexdigest(),
    }
    path = _cursor_path(ctx)
    if not os.path.isdir(ctx.config.state_dir):  # a missing state_dir is created 0700 (as offline.save does)
        os.makedirs(ctx.config.state_dir, mode=0o700, exist_ok=True)
        os.chmod(ctx.config.state_dir, 0o700)
    atomic.write(
        path,
        json.dumps(cur, sort_keys=True) + "\n",
        state_dir=ctx.config.state_dir,
        artifact="cursor",
        backup=False,
        new_mode=0o600,
    )


def _check_cursor(cur: dict | None, st: os.stat_result | None, data: bytes) -> None:
    if cur is None:
        raise SyncError("no audit cursor: run `inventory lock audit-reconcile --apply` once")
    if st is None or (cur["dev"], cur["ino"]) != (st.st_dev, st.st_ino):
        raise SyncError("audit-cursor-mismatch: audit.log is another file (inode)")
    if len(data) < cur["offset"]:
        raise SyncError("audit-cursor-mismatch: audit.log is shorter than the cursor")
    if hashlib.sha256(data[: cur["offset"]]).hexdigest() != cur["prefix_sha256"]:
        raise SyncError("audit-cursor-mismatch: the pushed part of audit.log was rewritten")


def _push(ctx, entries: list[tuple[int, dict, str]], st, data: bytes) -> int:
    pushed = 0
    for i in range(0, len(entries), PUSH_BATCH):
        batch = entries[i : i + PUSH_BATCH]
        body = {"lines": [{"line": line, "natural_key": key} for _end, line, key in batch]}
        answer = ctx.client().request("POST", "/lock/audit", body) or {}
        stored, known = int(answer.get("stored") or 0), int(answer.get("known") or 0)
        if stored + known != len(batch):  # B13:n3: every line of the batch must be accounted for
            raise SyncError(
                f"audit push: the API accounted for {stored + known} of {len(batch)} lines; cursor kept"
            )
        pushed += stored
        _write_cursor(ctx, st, data, batch[-1][0])
    return pushed


def _switched(ctx) -> bool:
    return (ctx.client().get("/settings/migration.switched") or {}).get("value") is True


def _first_cursor(ctx, st: os.stat_result | None, data: bytes) -> None:
    """No cursor yet (right after the switch, G14): the database already holds every audit.log line -> the
    cursor goes to EOF (what `audit-reconcile --apply` does when it has 0 lines to push); any line the
    database lacks -> refused, nothing pushed, no cursor (the owner runs audit-reconcile). Before the switch
    (or after an unswitch, which archives the cursor) nothing is set: the cursor is switched-install state."""
    if st is None:
        raise SyncError("no audit cursor: run `inventory lock audit-reconcile --apply` once")
    if not _switched(ctx):
        raise SyncError(
            "no audit cursor (migration not switched): run `inventory lock audit-reconcile --apply` once"
        )
    entries = _entries(data)
    have = _known(ctx, [k for _e, _l, k in entries])
    missing = sum(1 for e in entries if e[2] not in have)
    if missing:
        raise SyncError(
            f"no audit cursor and {missing} audit.log line(s) the database lacks: run"
            " `inventory lock audit-reconcile` (report), then `inventory lock audit-reconcile --apply`"
        )
    _write_cursor(ctx, st, data, len(_complete(data)))
    print("inventory: audit cursor set to the end of audit.log (the database holds every line)", file=ctx.err)


def push_audit(ctx, paths: lockops.Paths) -> int:
    """Rule 9: push the complete lines after the cursor. Returns the number of stored lines."""
    with lockops.flock(paths):
        data, st = _read_audit(paths)
    cur = _read_cursor(ctx)
    if cur is None:
        _first_cursor(ctx, st, data)
        return 0
    _check_cursor(cur, st, data)
    offset = cur["offset"] if cur else 0
    entries = [e for e in _entries(data) if e[0] > offset]
    return _push(ctx, entries, st, data) if entries else 0


def _db_tokens(snapshot: dict) -> set[str]:
    out = set()
    for h in snapshot.get("hosts") or []:
        out.add(h["name"])
        out.update(h.get("aliases") or [])
    return out


def _known(ctx, keys: list[str]) -> set[str]:
    have: set[str] = set()
    for i in range(0, len(keys), KNOWN_BATCH):
        answer = ctx.client().request(
            "POST", "/lock/audit/known", {"natural_keys": keys[i : i + KNOWN_BATCH]}
        )
        have.update((answer or {}).get("known") or [])
    return have


def audit_reconcile(ctx, apply: bool) -> int:
    paths = lockops.Paths(ctx)
    with lockops.flock(paths):
        data, st = _read_audit(paths)
    entries = _entries(data)
    have = _known(ctx, [k for _e, _l, k in entries])
    missing = [e for e in entries if e[2] not in have]
    tokens = _db_tokens(ctx.snapshot())
    send = [e for e in missing if not isinstance(e[1].get("host"), str) or e[1]["host"] in tokens]
    skipped = len(missing) - len(send)
    ctx.print(f"missing: {len(missing)}")
    if not apply:
        ctx.print(f"would push: {len(send)}")
        ctx.print(f"skipped: {skipped}")
        return EXIT_OK
    pushed = 0
    for i in range(0, len(send), PUSH_BATCH):
        body = {"lines": [{"line": line, "natural_key": key} for _end, line, key in send[i : i + PUSH_BATCH]]}
        pushed += int((ctx.client().request("POST", "/lock/audit", body) or {}).get("stored") or 0)
    _write_cursor(ctx, st, data, len(_complete(data)))
    ctx.print(f"pushed: {pushed}")
    ctx.print(f"skipped: {skipped}")
    return EXIT_OK


# ------------------------------------------------------------------------------------------------ purge


def _term_re(terms: Iterable[str]) -> re.Pattern | None:
    words = sorted({t for t in terms if isinstance(t, str) and t}, key=len, reverse=True)
    if not words:
        return None
    return re.compile(r"(?<![A-Za-z0-9_-])(?:" + "|".join(map(re.escape, words)) + r")(?![A-Za-z0-9_-])")


def _scrub(value: object, rx: re.Pattern) -> object:
    if isinstance(value, str):
        return rx.sub(PLACEHOLDER, value)
    if isinstance(value, list):
        return [_scrub(v, rx) for v in value]
    if isinstance(value, dict):  # B13:n3: a mapping key that names a term is scrubbed too
        return {
            (rx.sub(PLACEHOLDER, k) if isinstance(k, str) else k): _scrub(v, rx) for k, v in value.items()
        }
    return value


def _own_line(line: dict, terms: set[str]) -> bool:
    aliases = line.get("aliases") if isinstance(line.get("aliases"), list) else []
    return line.get("host") in terms or any(a in terms for a in aliases)


def _rewrite_line(raw: str, terms: set[str], rx: re.Pattern) -> str:
    try:
        line = json.loads(raw)
    except ValueError:
        return rx.sub(PLACEHOLDER, raw)
    if isinstance(line, dict) and _own_line(line, terms):
        return ""
    if rx.search(raw):
        nl = "\n" if raw.endswith("\n") else ""
        return json.dumps(_scrub(line, rx), ensure_ascii=False) + nl
    return raw


def _purge_audit(ctx, paths: lockops.Paths, terms: set[str], rx: re.Pattern) -> None:
    """Rule 10 step 4. B13:p1: the cursor stays RELATIVE - a valid cursor moves to the end of the rewritten
    pushed part (the rewrite is line by line), so lines appended after the last push are still pushed; a
    missing or mismatching cursor is left alone (the push then reports it)."""
    data, st = _read_audit(paths)
    try:
        cur = _read_cursor(ctx)
        _check_cursor(cur, st, data)
    except SyncError:
        cur = None
    pushed_end = cur["offset"] if cur else None
    out, offset, new_offset = [], 0, None
    for raw in data.decode("utf-8").splitlines(keepends=True):
        if pushed_end is not None and offset == pushed_end:
            new_offset = len("".join(out).encode("utf-8"))
        offset += len(raw.encode("utf-8"))
        out.append(_rewrite_line(raw, terms, rx))
    text = "".join(out)
    if pushed_end is not None and new_offset is None:
        new_offset = len(text.encode("utf-8")) if offset == pushed_end else None
    if text.encode("utf-8") != data:
        atomic.write(
            paths.audit, text, state_dir=paths.state_dir, artifact="audit", backup=False, live=paths.live
        )
    if new_offset is not None:
        new, st = _read_audit(paths)
        _write_cursor(ctx, st, new, new_offset)


def _purge_queue(ctx, paths: lockops.Paths, terms: set[str]) -> None:
    entries, kept, dropped = lockops.load_queue(paths), [], 0
    for e in entries:
        if e.get("host") in terms:
            dropped += 1
            continue
        if e.get("hosts"):
            e = {**e, "hosts": [h for h in e["hosts"] if h not in terms]}
        kept.append(e)
    if kept != entries:
        lockops._save_queue(paths, kept)  # noqa: SLF001 - the queue format of lockops
    if dropped:
        print(f"inventory: dropped {dropped} queued relock(s) of the deleted host", file=ctx.err)


def _files(root: str | None) -> list[str]:
    out = []
    if root and os.path.isdir(root):
        for base, _dirs, names in os.walk(root):
            out.extend(os.path.join(base, n) for n in sorted(names))
    return out


def _mentions_in(path: str, rx: re.Pattern) -> int | None:
    """First 1-based line naming a term, or None."""
    try:
        with open(path, encoding="utf-8", errors="replace") as fh:
            for no, line in enumerate(fh, 1):
                if rx.search(line):
                    return no
    except (FileNotFoundError, IsADirectoryError):
        return None
    return None


def _scan_targets(ctx, paths: lockops.Paths) -> list[tuple[str, str]]:
    """(label, path) of every local place rule 10 step 7 scans (the pre-switch copy excluded)."""
    targets = [("lock_registry", paths.registry), ("audit.log", paths.audit)]
    for art in regen.ARTIFACTS:
        if art.key != "lock_registry" and ctx.config.paths.get(art.path_key):
            targets.append((art.key, ctx.config.paths[art.path_key]))
    state = ctx.config.state_dir
    if state:
        targets.append(("queue", os.path.join(state, regen.QUEUE)))
        targets.append(("cache", offline.cache_path(state)))
        targets += [("backup", p) for p in _files(os.path.join(state, "backups"))]
    return targets


def local_mentions(ctx, terms: Iterable[str], report: bool = False) -> int:
    rx = _term_re(terms)
    if rx is None:
        return 0
    paths = lockops.Paths(ctx)
    found = 0
    for label, path in _scan_targets(ctx, paths):
        line = _mentions_in(path, rx)
        if line is not None:
            found += 1
            if report:
                print(f"inventory: purge: {label} still names a removed term (line {line})", file=ctx.err)
    return found


def _read_pending(ctx) -> list[str] | None:
    path = os.path.join(ctx.config.state_dir or "", PENDING)
    if not ctx.config.state_dir or not os.path.exists(path):
        return None
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        terms = doc["terms"]
    except (OSError, ValueError, KeyError, TypeError):
        raise SyncError("pending-purge.json cannot be read") from None
    if not isinstance(terms, list) or not all(isinstance(t, str) and t for t in terms):
        raise SyncError("pending-purge.json: terms must be a list of names")
    return terms


STALE_PENDING = 900.0  # s: far beyond the client timeout - a DELETE still in flight is answered by then


def _pending_age(ctx) -> float:
    try:
        return time.time() - os.stat(os.path.join(ctx.config.state_dir or "", PENDING)).st_mtime
    except OSError:
        return 0.0


def complete_purge(ctx, terms: list[str]) -> bool | None | str:
    """True = completed, False = incomplete, None = waiting, "dropped" (B13:p2, B14:h1). terms[0] is the
    deleted host's name: while it is still a host in the database the delete did not happen - nothing is
    purged; after STALE_PENDING seconds the pending file is dropped (the DELETE never reached the API).
    Another term that is a current name or alias belongs to another host now and is left out of the purge."""
    live = set(terms) & _db_tokens(ctx.snapshot())
    if terms and terms[0] in live:
        if _pending_age(ctx) > STALE_PENDING:
            with contextlib.suppress(FileNotFoundError):
                os.unlink(os.path.join(ctx.config.state_dir, PENDING))
            print(
                "inventory: purge: dropped (the host still exists: its delete never happened)", file=ctx.err
            )
            return "dropped"
        print("inventory: purge: waiting (the host is still in the database)", file=ctx.err)
        return None
    if live:
        print(f"inventory: purge: {len(live)} term(s) left out (now names of another host)", file=ctx.err)
        terms = [t for t in terms if t not in live]
    paths = lockops.Paths(ctx)
    term_set, rx = set(terms), _term_re(terms)
    if rx is None:
        return True
    with lockops.flock(paths):  # step 4
        _purge_audit(ctx, paths, term_set, rx)
        _purge_queue(ctx, paths, term_set)
    ok = True
    if not regen.live_problem(ctx, regen.ARTIFACTS):  # step 5
        snapshot = ctx.snapshot()
        ok = regen.generate(ctx, snapshot, regen.ARTIFACTS, removals=terms, report=ctx.err) == EXIT_OK
    else:
        print("inventory: purge: artifacts not regenerated (allow_live_write=false)", file=ctx.err)
        ok = False
    for path in _files(os.path.join(paths.state_dir or "", "backups")):  # step 6
        if _mentions_in(path, rx) is not None:
            os.unlink(path)
    ctx.snapshot()  # refreshes the offline cache
    kept = sum(1 for p in _files(ctx.config.pre_switch_dir) if _mentions_in(p, rx) is not None)
    if kept:
        print(
            f"inventory: pre-switch copy retains mentions in {kept} files (docs/decommission.md)",
            file=ctx.err,
        )
    api_left = sum(len(ctx.client().get("/mentions", {"term": t}) or []) for t in terms)  # step 7
    if api_left:
        print(f"inventory: purge: the API still lists {api_left} mention(s)", file=ctx.err)
    local_left = local_mentions(ctx, terms, report=True)
    if ok and not api_left and not local_left:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(ctx.config.state_dir, PENDING))
        return True
    return False


# ------------------------------------------------------------------------------------------------ sync


def _relock_db_only(ctx, paths: lockops.Paths, snapshot: dict) -> int:
    with lockops.flock(paths):
        _text, registry = lockops._read_registry(paths)  # noqa: SLF001 - same reader as lockops
    local = {h["name"]: h for h in registry.hosts}
    done = 0
    for host in snapshot.get("hosts") or []:
        lock = host.get("lock") or {}
        if lock.get("state") != "UNLOCKED":
            continue
        mine = local.get(host["name"]) or {}
        if mine.get("state") == "UNLOCKED" and mine.get("unlocked_for") == lock.get("unlocked_for"):
            continue
        name = host["name"]
        try:
            ctx.client().request(
                "POST", f"/hosts/{urllib.parse.quote(name, safe='')}/lock/relock", {"by": "lock-sync"}
            )
        except api_client.ApiError as exc:
            if exc.status != 404:
                raise
            continue
        done += 1
    return done


# B13:l3/p2: a step error ends that step only (exit 1); Offline still ends the sync (exit 4, rule 6)
STEP_ERRORS = (SyncError, api_client.ApiError, lockops.LockError, regen.Refused, UnicodeDecodeError)


def _step_error(ctx, what: str, exc: Exception) -> None:
    if isinstance(exc, api_client.ApiError):
        text = f"{what}: API {exc.status} {exc.error}".strip()
    elif isinstance(exc, UnicodeDecodeError):
        text = f"{what}: not UTF-8"
    else:
        text = str(exc) if isinstance(exc, SyncError) else f"{what}: {exc}"
    print(f"inventory: {text}", file=ctx.err)


def _purge_step(ctx) -> tuple[str, bool]:
    try:
        terms = _read_pending(ctx)
        if terms is None:
            return "none", True
        done = complete_purge(ctx, terms)
    except STEP_ERRORS as exc:
        _step_error(ctx, "purge", exc)
        return "incomplete", False
    if done == "dropped":
        return "dropped", True
    return {True: "completed", False: "incomplete", None: "waiting"}[done], done is True


def _rename_path(ctx) -> str:
    return os.path.join(ctx.config.state_dir or "", PENDING_RENAME)


def _exists(ctx, name: str) -> bool:
    try:
        ctx.client().get(f"/hosts/{urllib.parse.quote(name, safe='')}")
    except api_client.ApiError as exc:
        if exc.status == 404:
            return False
        raise
    return True


def _rename_step(ctx) -> tuple[str | None, dict | None]:
    """B14:h2: a pending rename (the CLI lost the API's answer). OLD gone and NEW present -> the renames for
    this sync's regeneration ("completed"); OLD still a host (or neither) -> it never happened, the file is
    dropped."""
    path = _rename_path(ctx)
    if not ctx.config.state_dir or not os.path.exists(path):
        return None, None
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
        old, new, aliases = doc["old"], doc["new"], doc.get("aliases") or {}
    except (OSError, ValueError, KeyError, TypeError):
        raise SyncError("pending-rename.json cannot be read") from None
    if not (isinstance(old, str) and isinstance(new, str) and isinstance(aliases, dict)):
        raise SyncError("pending-rename.json: old / new must be names")
    if not _exists(ctx, old) and _exists(ctx, new):
        return "completed", {old: new, **{a: b for a, b in aliases.items() if isinstance(b, str) and a != b}}
    os.unlink(path)
    return "dropped", None


def sync(ctx) -> int:
    paths = lockops.Paths(ctx)
    code = EXIT_OK
    try:
        rename_state, renames = _rename_step(ctx)
    except STEP_ERRORS as exc:
        _step_error(ctx, "rename", exc)
        rename_state, renames, code = "incomplete", None, EXIT_ERROR
    if rename_state:
        ctx.print(f"rename: {rename_state}")
    state, ok = _purge_step(ctx)
    ctx.print(f"purge: {state}")
    if not ok:
        code = EXIT_ERROR
    before = len(lockops.load_queue(paths))
    try:
        notices = lockops.replay_queue(ctx, paths)
    except api_client.ApiError as exc:  # rule 6(b): other errors keep the entry; the next sync retries
        print(f"inventory: queued relocks kept (API {exc.status})", file=ctx.err)
        notices, code = [], EXIT_ERROR
    for notice in notices:
        print(f"inventory: {notice}", file=ctx.err)
    quarantined = sum(1 for n in notices if n.startswith("quarantined"))
    if quarantined:  # B13:l3: reported once, the entry waits in refused.jsonl for the owner
        code = EXIT_ERROR
    ctx.print(f"queue replayed: {before - len(lockops.load_queue(paths)) - len(notices)}")
    try:
        ctx.print(f"pushed: {push_audit(ctx, paths)}")
    except STEP_ERRORS as exc:
        _step_error(ctx, "audit push refused", exc)
        ctx.print("pushed: 0")
        code = EXIT_ERROR
    try:
        ctx.print(f"relocked in the database: {_relock_db_only(ctx, paths, ctx.snapshot())}")
    except STEP_ERRORS as exc:
        _step_error(ctx, "database relock", exc)
        ctx.print("relocked in the database: 0")
        code = EXIT_ERROR
    if regen.after_write(ctx, renames=renames):
        code = EXIT_ERROR
    elif renames and ctx.config.allow_live_write:  # regenerated with the renames: the rename is complete
        with contextlib.suppress(FileNotFoundError):
            os.unlink(_rename_path(ctx))
    return code
