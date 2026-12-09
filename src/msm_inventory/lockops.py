"""Local lock operations (plan 1.7 rules 2-5, D3, e1, e6; T33A). Stdlib only.

Paths: <lock_dir>/registry.yaml, <lock_dir>/audit.log, <lock_dir>/.lock (config paths.lock_dir) and the
offline relock queue <state_dir>/queue/relock.jsonl (dir 0700, file 0600) with the local monotonic counter
<state_dir>/queue/qseq. Every write of the registry, the audit.log or the queue holds
fcntl.flock(<lock_dir>/.lock, LOCK_EX) (rule 2; polled until LOCK_TIMEOUT) and reads the CURRENT files
inside it.

unlock(ctx, host, task, authorization)   (rule 4)
  1. replay the relock queue (replay_queue; Offline or another API error -> exit 4
     `unlock impossible offline`);
  2. under the flock: a relock line of the host (name, alias or `all`) appended to audit.log since the command
     started means a relock ran while unlock waited -> exit 3, nothing changed (a relock wins the race);
     POST /v1/hosts/HOST/lock/unlock; Offline -> exit 4, nothing written; API refusal -> exit 1/3;
  3. after the 200: that host's entry gets exactly the returned values (state UNLOCKED, unlocked_for = task,
     unlocked_by_text = authorization, unlocked_at = line ts) by a text edit of its four lock lines (every
     other byte unchanged, re-parsed and compared), atomic write; then the API's journal line is appended
     verbatim (so its natural key matches the database row). A failed local write (host absent locally, a
     parse or I/O error) leaves the host LOCKED locally, exit 1 - the next sync relocks the database
     (fail-safe).
relock(ctx, host | all, by, reason)       (rule 5) - always works locally:
  under the flock: an UNLOCKED local entry (all of them for --all) becomes LOCKED (unlocked_* null), atomic
  write, one audit line ({ts, action: relock, host, by, previous_state, previous_task[, reason]} or
  {ts, action: relock, all: true, by[, reason]}), then a queue entry {qseq, host | all + hosts, by[, reason],
  ts}; release; then the API relock (relock-all). Success -> the entry is removed; offline or an API error ->
  exit 0 with a `QUEUED` warning; 404 host-not-found -> the entry is dropped (exit 1 when the host is unknown
  locally too). relock-all answers per host: an entry with an `error` keeps the queue entry (B11:b2). After a
  successful API relock the rest of the queue is replayed as well (best effort).
replay_queue(ctx) -> notices: queued relocks in qseq order; a 404 host-not-found drops the entry with the
  notice `dropped queued relock qseq=<n> (host deleted)` (no name); Offline / other API errors stop the replay
  and are raised (callers: unlock -> exit 4; sync keeps the entries).
status(ctx): one row per host - local state (registry) and DB state (GET /v1/lock; `?` offline) - and the
  queue length. Never changes anything.
"""

from __future__ import annotations

import contextlib
import datetime as dt
import fcntl
import hashlib
import json
import os
import time
import urllib.parse

from msm_inventory import atomic, regen, safety, secret_guard, validate
from msm_inventory import client as api_client
from msm_inventory.parsers import ParseError
from msm_inventory.parsers import lock_registry as reg_parser
from msm_inventory.parsers.lock_audit import canonical

__all__ = [
    "LOCK_TIMEOUT",
    "LockError",
    "flock",
    "natural_digest",
    "relock",
    "replay_queue",
    "status",
    "unlock",
]

LOCK_TIMEOUT = 30.0
EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED, EXIT_OFFLINE = 0, 1, 2, 3, 4
BY = "hermes"
LOCKED = {"state": "LOCKED", "unlocked_for": None, "unlocked_by_text": None, "unlocked_at": None}
QUARANTINE_STATUS = frozenset(
    {400, 413, 422}
)  # B13:l3: the API refuses the entry itself, a retry never helps
REFUSED = "refused.jsonl"


class LockError(Exception):
    """A local lock file cannot be read or changed. Messages never carry a value."""


def natural_digest(line: dict) -> str:
    return hashlib.sha256(canonical(line).encode("utf-8")).hexdigest()


def _now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


# ------------------------------------------------------------------------------------------------ files


class Paths:
    def __init__(self, ctx) -> None:
        lock_dir = ctx.config.paths.get("lock_dir")
        if not lock_dir:
            raise LockError("lock commands need paths.lock_dir in the config")
        self.lock_dir = lock_dir
        self.registry = os.path.join(lock_dir, "registry.yaml")
        self.audit = os.path.join(lock_dir, "audit.log")
        self.lock = os.path.join(lock_dir, ".lock")
        self.state_dir = ctx.config.state_dir
        self.live = ctx.config.allow_live_write
        self.queue = os.path.join(self.state_dir, regen.QUEUE) if self.state_dir else None


@contextlib.contextmanager
def flock(paths: Paths, timeout: float = LOCK_TIMEOUT):
    safety.check_write_target(paths.lock, live=paths.live)
    try:
        fd = os.open(paths.lock, os.O_RDWR | os.O_CREAT, 0o600)
    except OSError as exc:
        raise LockError(f"cannot open the registry lock ({type(exc).__name__})") from None
    try:
        deadline = time.monotonic() + timeout
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                break
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise LockError(f"the registry lock is held by another process ({timeout:g} s)") from None
                time.sleep(0.05)
        yield
    finally:
        os.close(fd)  # releases the flock


def _read_registry(paths: Paths) -> tuple[str, reg_parser.Registry]:
    try:
        with open(paths.registry, encoding="utf-8", newline="") as fh:
            text = fh.read()
        return text, reg_parser.parse(text)
    except ParseError as exc:
        raise LockError(f"the local registry does not parse (line {exc.line_no})") from None
    except (OSError, UnicodeDecodeError) as exc:
        raise LockError(f"the local registry cannot be read ({type(exc).__name__})") from None


def _tokens(host: str) -> list[str]:
    """B14-D2: the lookup keys of a HOST token as the core resolves it - stripped, lower-cased, a leading
    `user@` dropped - plus the same without a `:port` suffix (host:port)."""
    t = (host or "").strip().lower()
    if "@" in t:
        t = t.rsplit("@", 1)[1]
    out = [t]
    base, sep, port = t.rpartition(":")
    if sep and base and port.isdigit() and ":" not in base:
        out.append(base)
    return [x for x in out if x]


def _entry(registry: reg_parser.Registry, host: str) -> dict | None:
    """The registry entry HOST names: exact name or alias first, then the core's rule (B14:k1) - name, alias
    or ip, case-insensitive, `user@` dropped, `:port` dropped (B14-D2)."""
    exact = next((h for h in registry.hosts if host == h["name"] or host in (h.get("aliases") or [])), None)
    if exact is not None:
        return exact
    for key in _tokens(host):
        for h in registry.hosts:
            names = [h.get("name"), *(h.get("aliases") or []), h.get("ip")]
            if key in [str(x).lower() for x in names if x]:
                return h
    return None


def _set_lock_lines(text: str, registry: reg_parser.Registry, name: str, values: dict) -> str:
    """TEXT with the four lock lines of entry NAME replaced (every other byte kept), checked by re-parsing."""
    lines = text.split("\n")
    head = f"  - name: {json.dumps(name, ensure_ascii=False)}"
    try:
        start = lines.index(head)
    except ValueError:
        raise LockError("the host entry was not found in the local registry") from None
    end = start + 1
    while end < len(lines) and lines[end].startswith("    "):
        end += 1
    done = set()
    for i in range(start + 1, end):
        key = lines[i][4:].split(":", 1)[0]
        if key in reg_parser.LOCK_FIELDS and lines[i].startswith(f"    {key}: "):
            lines[i] = f"    {key}: {json.dumps(values[key], ensure_ascii=False)}"
            done.add(key)
    if done != set(reg_parser.LOCK_FIELDS):
        raise LockError("the host entry lacks a lock line")
    new_text = "\n".join(lines)
    try:
        new = reg_parser.parse(new_text)
    except ParseError as exc:
        raise LockError(f"the edited registry does not parse (line {exc.line_no})") from None
    want = [{**h, **values} if h["name"] == name else h for h in registry.hosts]
    if new.hosts != want or new.exceptions != registry.exceptions or new.header != registry.header:
        raise LockError("the edited registry re-parses to a different structure")
    return new_text


def _write_registry(paths: Paths, text: str) -> None:
    atomic.write(paths.registry, text, state_dir=paths.state_dir, artifact="lock_registry", live=paths.live)


def _append_audit(paths: Paths, line: dict) -> None:
    safety.check_write_target(paths.audit, live=paths.live)
    data = (json.dumps(line, ensure_ascii=False) + "\n").encode("utf-8")
    fd = os.open(paths.audit, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view) :]
        os.fsync(fd)
    finally:
        os.close(fd)


def _audit_size(paths: Paths) -> int:
    try:
        return os.stat(paths.audit).st_size
    except FileNotFoundError:
        return 0


def _relocked_since(paths: Paths, offset: int, entry: dict | None, host: str) -> bool:
    names = {host} | ({entry["name"], *(entry.get("aliases") or [])} if entry else set())
    try:
        with open(paths.audit, "rb") as fh:
            fh.seek(offset)
            tail = fh.read().decode("utf-8", "replace")
    except FileNotFoundError:
        return False
    for raw in tail.splitlines():
        try:
            line = json.loads(raw)
        except ValueError:
            continue
        relock_line = isinstance(line, dict) and line.get("action") == "relock"
        if relock_line and (line.get("all") is True or line.get("host") in names):
            return True
    return False


def _text_problem(value: object, registry_value: bool = False) -> str | None:
    """None when VALUE passes the API's text rules (check_text, no secret shape, B13:l3) - and, for the texts
    that are written into the registry, check_registry_value (no ' #', B13:l4). Never echoes the value."""
    try:
        (validate.check_registry_value if registry_value else validate.check_text)(value)
        validate.check_text(value)
    except validate.ValidationError as exc:
        return exc.reason
    if secret_guard.is_secret_value(value):
        return "looks like a secret"
    return None


# ------------------------------------------------------------------------------------------------ queue


def _queue_dir(paths: Paths) -> str:
    if not paths.queue:
        raise LockError("the relock queue needs a state_dir in the config")
    qdir = os.path.dirname(paths.queue)
    os.makedirs(qdir, mode=0o700, exist_ok=True)
    os.chmod(qdir, 0o700)
    return qdir


def load_queue(paths: Paths) -> list[dict]:
    if not paths.queue:
        return []
    try:
        with open(paths.queue, encoding="utf-8") as fh:
            raw = fh.read().splitlines()
    except FileNotFoundError:
        return []
    out = []
    for line in raw:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("qseq"), int):
            out.append(entry)
    return sorted(out, key=lambda e: e["qseq"])


def _save_queue(paths: Paths, entries: list[dict]) -> None:
    _queue_dir(paths)
    text = "".join(json.dumps(e, ensure_ascii=False, sort_keys=True) + "\n" for e in entries)
    atomic.write(paths.queue, text, state_dir=paths.state_dir, artifact="queue", backup=False, new_mode=0o600)


def _read_qseq(paths: Paths) -> int:
    """The local monotonic relock counter (0 when absent). Every relock advances it (B13:l2)."""
    if not paths.queue:
        return 0
    try:
        with open(os.path.join(os.path.dirname(paths.queue), "qseq"), encoding="utf-8") as fh:
            return int(fh.read().strip() or 0)
    except FileNotFoundError:
        return 0
    except (OSError, ValueError):
        raise LockError("state_dir/queue/qseq is not a number") from None


def _next_qseq(paths: Paths) -> int:
    counter = os.path.join(_queue_dir(paths), "qseq")
    last = max([_read_qseq(paths), *(e["qseq"] for e in load_queue(paths))])
    atomic.write(counter, f"{last + 1}\n", state_dir=paths.state_dir, artifact="queue", backup=False)
    return last + 1


def _drop(paths: Paths, qseq: int) -> None:
    with flock(paths):
        _save_queue(paths, [e for e in load_queue(paths) if e["qseq"] != qseq])


def _quarantine(paths: Paths, entry: dict) -> None:
    """B13:l3: move an entry the API refuses (400/413/422) to state_dir/queue/refused.jsonl (0600), so it
    never blocks the later entries, unlock or sync. The database side is covered by sync step (d)."""
    with flock(paths):
        path = os.path.join(_queue_dir(paths), REFUSED)
        try:
            with open(path, encoding="utf-8") as fh:
                old = fh.read()
        except FileNotFoundError:
            old = ""
        if old and not old.endswith("\n"):
            old += "\n"
        text = old + json.dumps(entry, ensure_ascii=False, sort_keys=True) + "\n"
        atomic.write(path, text, state_dir=paths.state_dir, artifact="queue", backup=False, new_mode=0o600)
        _save_queue(paths, [e for e in load_queue(paths) if e["qseq"] != entry["qseq"]])


def _send(client: api_client.Client, entry: dict) -> list[dict]:
    """Replay one queue entry; the per-host errors of relock-all (empty = every host done)."""
    body = {"by": entry.get("by") or BY}
    if isinstance(entry.get("ts"), str):
        body["ts"] = entry["ts"]
    if entry.get("reason"):
        body["reason"] = entry["reason"]
    if entry.get("all"):
        answer = client.request("POST", "/lock/relock-all", body) or {}
        return [r for r in answer.get("relocked") or [] if r.get("error")]
    client.request("POST", f"/hosts/{urllib.parse.quote(entry['host'], safe='')}/lock/relock", body)
    return []


def replay_queue(ctx, paths: Paths | None = None) -> list[str]:
    paths = paths or Paths(ctx)
    notices = []
    for entry in load_queue(paths):
        try:
            errors = _send(ctx.client(), entry)
        except api_client.ApiError as exc:
            if exc.status == 404 and exc.error == "host-not-found":
                _drop(paths, entry["qseq"])
                notices.append(f"dropped queued relock qseq={entry['qseq']} (host deleted)")
                continue
            if exc.status in QUARANTINE_STATUS:
                _quarantine(paths, entry)
                notices.append(
                    f"quarantined queued relock qseq={entry['qseq']} (API {exc.status}): moved to "
                    f"state_dir/queue/{REFUSED}; the next sync relocks the database"
                )
                continue
            raise
        if errors:
            raise api_client.ApiError(500, "relock-all left hosts unlocked")
        _drop(paths, entry["qseq"])
    return notices


# ------------------------------------------------------------------------------------------------ commands


def _proven(answer: object, entry: dict, task: str, authorization: str) -> dict | None:
    """B13:l1: the registry values of an API answer that PROVES the unlock asked for, else None."""
    if not isinstance(answer, dict) or answer.get("state") != "UNLOCKED":
        return None
    name, line = answer.get("host"), answer.get("line")
    if not isinstance(name, str) or name != entry["name"] or not isinstance(line, dict):
        return None
    ts = line.get("ts")
    if (
        line.get("action") != "unlock"
        or line.get("host") != name
        or line.get("task") != task
        or not any(ch.isalnum() for ch in task)
        or line.get("authorization") != authorization
        or not isinstance(ts, str)
        or not ts.strip()
        or _text_problem(ts, registry_value=True)
    ):
        return None
    return {"state": "UNLOCKED", "unlocked_for": task, "unlocked_by_text": authorization, "unlocked_at": ts}


def _relock_db(ctx, host: str, by: str = BY, reason: str | None = None) -> bool:
    """Best effort: relock HOST in the database at once (True = the API answered)."""
    body = {"by": by, **({"reason": reason} if reason else {})}
    try:
        ctx.client().request("POST", f"/hosts/{urllib.parse.quote(host, safe='')}/lock/relock", body)
    except (api_client.Offline, api_client.ApiError):
        return False
    return True


def _relock_db_all(ctx, by: str = BY, reason: str | None = None) -> bool:
    body = {"by": by, **({"reason": reason} if reason else {})}
    try:
        answer = ctx.client().request("POST", "/lock/relock-all", body) or {}
    except (api_client.Offline, api_client.ApiError):
        return False
    return not [r for r in answer.get("relocked") or [] if isinstance(r, dict) and r.get("error")]


def unlock(ctx, host: str, task: str, authorization: str, by: str = BY) -> int:
    for label, value in (("task", task), ("authorization", authorization)):  # B13:l4: before any API call
        problem = _text_problem(value, registry_value=True)
        if problem is None and not any(ch.isalnum() for ch in value):
            problem = "is blank"
        if problem:
            return ctx.fail(f"--{label} {problem}; nothing sent", EXIT_USAGE)
    paths = Paths(ctx)
    started = _audit_size(paths)
    counter = _read_qseq(paths)  # B13:l2: any relock from now on advances it
    try:
        for notice in replay_queue(ctx, paths):
            print(f"inventory: {notice}", file=ctx.err)
    except (api_client.Offline, api_client.ApiError):
        return ctx.fail("unlock impossible offline (the relock queue could not be replayed)", EXIT_OFFLINE)
    with flock(paths):
        text, registry = _read_registry(paths)
        entry = _entry(registry, host)
        if entry is None:  # B13:l4: the local write would be impossible - nothing is sent
            return ctx.fail(
                "the host is not in the local registry; nothing sent (run `inventory lock sync` first)"
            )
        if _relocked_since(paths, started, entry, host) or _read_qseq(paths) != counter or load_queue(paths):
            return ctx.fail("a relock ran while unlock waited; not unlocked", EXIT_REFUSED)
        body = {"task": task, "authorization": authorization, "by": by}
        try:
            answer = ctx.client().request(
                "POST", f"/hosts/{urllib.parse.quote(entry['name'], safe='')}/lock/unlock", body
            )
        except api_client.Offline:
            return ctx.fail("unlock impossible offline", EXIT_OFFLINE)
        except api_client.ApiError as exc:
            code = EXIT_REFUSED if exc.status in (403, 409) else EXIT_ERROR
            return ctx.fail(f"API {exc.status} {exc.error}".strip(), code)
        values = _proven(answer, entry, task, authorization)
        if values is None:
            relocked = _relock_db(ctx, entry["name"])
            return ctx.fail(
                "unlocked in the database?, the answer was not understood: the host stays LOCKED locally; "
                + ("the database was relocked" if relocked else "the next sync relocks the database"),
                EXIT_REFUSED,
            )
        name, line = entry["name"], answer["line"]
        try:
            _write_registry(paths, _set_lock_lines(text, registry, name, values))
        except (LockError, OSError, atomic.AtomicWriteError) as exc:
            if isinstance(exc, safety.LiveWriteBlocked):
                raise
            reason = exc if isinstance(exc, LockError) else type(exc).__name__
            relocked = _relock_db(ctx, name)
            return ctx.fail(
                f"unlocked in the database, but the local write failed ({reason}): the host stays LOCKED "
                "locally; "
                + ("the database was relocked" if relocked else "the next sync relocks the database")
            )
        _append_audit(paths, line)
    ctx.print(f"unlocked {name} for {values['unlocked_for']}")
    return regen.after_write(ctx) or EXIT_OK


def _write_registry_relock(ctx, paths: Paths, text: str) -> None:
    """B13:r2: relock always works locally - the LOCKED write goes on when its backup fails."""
    try:
        _write_registry(paths, text)
    except (OSError, atomic.AtomicWriteError) as exc:
        if isinstance(exc, safety.LiveWriteBlocked):
            raise
        atomic.write(
            paths.registry,
            text,
            state_dir=paths.state_dir,
            artifact="lock_registry",
            backup=False,
            live=paths.live,
        )
        print(f"inventory: registry written without a backup ({type(exc).__name__})", file=ctx.err)


def _relock_local(
    ctx, paths: Paths, host: str | None, by: str, reason: str | None
) -> tuple[dict, bool, list[str]]:
    """Under the flock: LOCKED write, audit line, queue entry. Returns (queue entry, host known locally, names
    that could not be relocked locally). --all is per host (B13:r2): an entry the text edit cannot relock is
    reported, the others are still written."""
    known_locally, failed = True, []
    with flock(paths):
        text, registry = _read_registry(paths)
        if host is None:
            targets = [h for h in registry.hosts if h.get("state") == "UNLOCKED"]
        else:
            entry = _entry(registry, host)
            known_locally = entry is not None
            targets = [entry] if entry is not None and entry.get("state") == "UNLOCKED" else []
        done = []
        for t in targets:
            try:
                text = _set_lock_lines(text, registry, t["name"], LOCKED)
            except LockError:
                if host is not None:
                    raise
                failed.append(t["name"])
                continue
            registry = reg_parser.parse(text)
            done.append(t)
        if done:
            _write_registry_relock(ctx, paths, text)
            if host is None:
                line = {"ts": _now(), "action": "relock", "all": True, "by": by}
            else:
                line = {"ts": _now(), "action": "relock", "host": done[0]["name"], "by": by}
                line["previous_state"] = "UNLOCKED"
                if done[0].get("unlocked_for") is not None:
                    line["previous_task"] = done[0]["unlocked_for"]
            if reason:
                line["reason"] = reason
            _append_audit(paths, line)
        # B16 flake: the entry carries the ts of the local line, so the replayed API relock journals the same
        # line (same natural key -> known at the push) even when the replay runs in a later second
        queued = {"qseq": _next_qseq(paths), "by": by, "ts": line["ts"] if done else _now()}
        if host is None:
            queued.update({"all": True, "host": None, "hosts": [t["name"] for t in targets]})
        elif known_locally:
            queued["host"] = entry["name"]
        else:
            queued["host"] = host.strip()
        if reason:
            queued["reason"] = reason
        _save_queue(paths, [*load_queue(paths), queued])
    return queued, known_locally, failed


UNKNOWN = "unknown host locally (unknown hosts are always LOCKED)"


def relock(ctx, host: str | None, by: str = BY, reason: str | None = None) -> int:  # noqa: PLR0911
    if _text_problem(by) or not any(ch.isalnum() for ch in by):
        print(f"inventory: relock author not accepted by the API; `{BY}` is used", file=ctx.err)
        by = BY
    if reason is not None and _text_problem(reason):  # B13:l3: never queue a text the API refuses
        print("inventory: --reason dropped (not a single-line text the API accepts); relocking", file=ctx.err)
        reason = None
    paths = Paths(ctx)
    try:
        entry, known_locally, failed = _relock_local(ctx, paths, host, by, reason)
    except (LockError, OSError, atomic.AtomicWriteError) as exc:
        if isinstance(exc, safety.LiveWriteBlocked):
            raise
        # B13:r2: the local relock failed - still relock the database, and say so (exit 1)
        done = _relock_db_all(ctx, by, reason) if host is None else _relock_db(ctx, host.strip(), by, reason)
        why = exc if isinstance(exc, LockError) else type(exc).__name__
        return ctx.fail(
            f"the local relock failed ({why}); "
            + ("the database was relocked" if done else "the database could not be relocked either")
        )
    what = "every host" if host is None else entry["host"]
    local = f"relocked {what} locally" if known_locally else UNKNOWN
    code = EXIT_OK
    try:
        errors = _send(ctx.client(), entry)
    except api_client.Offline:
        print(f"inventory: QUEUED: {local}; the database follows at the next sync", file=ctx.err)
        return _failed_locally(ctx, failed)
    except api_client.ApiError as exc:
        if exc.status == 404 and exc.error == "host-not-found":
            _drop(paths, entry["qseq"])
            if not known_locally:  # B14:k3: like the core - unknown hosts are LOCKED, exit 0
                print(f"inventory: {UNKNOWN}; the database does not know it either", file=ctx.err)
                return EXIT_OK
            print("inventory: the database does not know this host; relocked locally", file=ctx.err)
            return EXIT_OK
        if exc.status in QUARANTINE_STATUS:
            _quarantine(paths, entry)
            return ctx.fail(
                f"{local}; the database refused the relock (API {exc.status}), the entry is "
                f"quarantined in state_dir/queue/{REFUSED}; the next sync relocks the database"
            )
        print(f"inventory: QUEUED: {local}; API {exc.status} - retried at the next sync", file=ctx.err)
        return _failed_locally(ctx, failed)
    if errors:
        print(f"inventory: QUEUED: {len(errors)} host(s) not relocked in the database yet", file=ctx.err)
        code = _failed_locally(ctx, failed)
        return code
    _drop(paths, entry["qseq"])
    ctx.print(f"relocked {what}" if known_locally else f"relocked {what} in the database ({UNKNOWN})")
    with contextlib.suppress(api_client.Offline, api_client.ApiError):  # the API answers: older entries too
        for notice in replay_queue(ctx, paths):
            print(f"inventory: {notice}", file=ctx.err)
    return _failed_locally(ctx, failed) or regen.after_write(ctx) or EXIT_OK


def _failed_locally(ctx, failed: list[str]) -> int:
    """B13:r2: --all relocks per host; a host whose entry could not be edited is reported (exit 1)."""
    if not failed:
        return EXIT_OK
    return ctx.fail(
        "not relocked locally (entry cannot be edited): "
        + ", ".join(failed)
        + "; the database relock is queued"
    )


def status(ctx) -> int:
    paths = Paths(ctx)
    _text, registry = _read_registry(paths)
    db: dict | None = None
    try:
        answer = ctx.client().get("/lock") or {}
        db = {h["host"]: h["state"] for h in answer.get("hosts") or []}
    except api_client.Offline:
        print("inventory: offline: database states unknown (?)", file=ctx.err)
    names = sorted({h["name"] for h in registry.hosts} | set(db or {}))
    local = {h["name"]: h.get("state") or "LOCKED" for h in registry.hosts}
    rows = [("HOST", "LOCAL", "DB")] + [
        (n, local.get(n, "LOCKED(absent)"), "?" if db is None else db.get(n, "-")) for n in names
    ]
    width = max(len(r[0]) for r in rows)
    for r in rows:
        ctx.print(f"{r[0].ljust(width)}  {r[1]:<14}  {r[2]}".rstrip())
    queued = len(load_queue(paths))
    if queued:
        print(f"inventory: {queued} queued relock(s) wait for the next sync", file=ctx.err)
    return EXIT_OK
