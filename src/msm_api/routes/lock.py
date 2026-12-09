"""Lock endpoints (plan 1.6 Lock, 1.7 r4-r9, D3, e6, c2-e2) - the only API path that changes a lock state.

- GET /v1/lock -> {"default_state": "LOCKED", "hosts": [{host, state, unlocked_for, unlocked_by_text,
  unlocked_at, lock_seq}]} (a host without a host_lock row is LOCKED with lock_seq 0; lock_seq = the database
  journal seq of the row that set the state).
- POST /v1/hosts/{name}/lock/unlock {task, authorization, by?} (name or alias): task and authorization
  non-blank single-line text, no secret shape (else 422); unknown host -> 404 {"error": "host-not-found"}.
  Writes UNLOCKED (unlocked_for = task, unlocked_by_text = authorization verbatim, unlocked_at = ts) and the
  journal line {ts, action: unlock, host, by (default "api"), task, authorization, previous_state
  [, previous_task]} (source api) through msm_lock_change - state and audit row in ONE transaction.
- POST /v1/hosts/{name}/lock/relock {by, reason?, ts?}: UNLOCKED -> LOCKED (unlocked_* cleared) with the line
  {ts, action: relock, host, by, previous_state, previous_task[, reason]}; an already LOCKED host -> 200
  {changed: false}, nothing written (a replayed queued relock is idempotent). `ts` (B16) = the ts of the
  queued local relock line: used when it is not older than the unlock it ends, so the replay journals the
  same line as the local audit.log (same natural key) in any later second; a ts later than now + 120 s or
  not a UTC second -> 422. relock-all accepts and checks `ts` but writes its own now.
- POST /v1/lock/relock-all {by, reason?}: every UNLOCKED host as above, each line with "all": true; best
  effort per host (B9:r8): each step runs in a savepoint, a vanished host or a database error of one step is
  listed as {host, changed: false, error} and the others are relocked; never 404.
- Answers of a change: {host, state, lock_seq, changed, line, natural_key} - `line` is the journal line in
  key order, so lockops can append exactly that line to the local audit.log (its natural key then matches).
- POST /v1/lock/audit {lines: [{line, natural_key}]}: local audit.log lines (source local), idempotent by
  natural_key (an existing key is counted as known); the key must be sha256(canonical line) + ":" + n; a
  line's host (name or alias) links host_id, an unknown host is stored with host_id NULL. A pushed line never
  changes a lock state. Any bad line -> 422 and nothing is stored. -> {stored, known}.
- POST /v1/lock/audit/known {natural_keys: [...]} -> {"known": [the stored subset, request order]}.
- task / authorization need a letter or digit (B9:r9); pushed line keys are text-checked and a bad or
  secret-shaped key is reported at its parent path; unknown body keys are never echoed (B9:r6).
Changes serialise on an advisory transaction lock; the n of a new natural key is the highest stored n of the
same digest + 1 (B9:r7). `journal()` appends the host-less exception lines of the exception routes (B9-D1).
"""

from __future__ import annotations

import datetime as dt
import hashlib
import re

import psycopg
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from msm_api import mentions
from msm_api.errors import db_error
from msm_inventory import secret_guard
from msm_inventory import validate as v
from msm_inventory.parsers.lock_audit import COLUMN_KEYS, IDENTIFIER_KEYS, canonical

router = APIRouter(tags=["lock"])

NATURAL_KEY_RE = re.compile(r"([0-9a-f]{64}):[1-9][0-9]{0,9}")
MAX_PUSH = 5000
MAX_KNOWN = 10000
LOCK_TX = "SELECT pg_advisory_xact_lock(hashtext('msm.lock'))"


class _Refused(Exception):
    def __init__(self, status: int, error: str, **extra) -> None:
        super().__init__(error)
        self.response = JSONResponse({"error": error, **extra}, status_code=status)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class UnlockBody(_Strict):
    task: str
    authorization: str
    by: str | None = None


class RelockBody(_Strict):
    by: str
    reason: str | None = None
    ts: str | None = None  # B16: the ts of a queued local relock line (replay)


class AuditEntry(_Strict):
    line: dict
    natural_key: str


class AuditPush(_Strict):
    lines: list[AuditEntry] = Field(max_length=MAX_PUSH)


class KnownBody(_Strict):
    natural_keys: list[str] = Field(max_length=MAX_KNOWN)


def _issue(path: str, kind: str, reason: str) -> dict:
    return {"path": path, "kind": kind, "reason": reason}


def has_text(text: str) -> bool:
    """B9:r9: a required text (task, authorization) holds at least one letter or digit - whitespace,
    zero-width characters and punctuation alone are blank. The text itself is kept verbatim."""
    return any(ch.isalnum() for ch in text)


def loc_path(error: dict) -> str:
    """The issue path of a pydantic error; the key of an unknown body key is replaced by a fixed token (B9:r6:
    an unknown key may be secret-shaped and is never echoed)."""
    loc = list(error["loc"])
    if error.get("type") == "extra_forbidden" and loc:
        loc[-1] = "<unknown key>"
    return "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in loc)


def _parse(model, body: object) -> dict:
    if not isinstance(body, dict):
        raise _Refused(422, "invalid-request", issues=[_issue("$", "structure", "an object")])
    try:
        return model.model_validate(body).model_dump()
    except ValidationError as exc:
        issues = [_issue(loc_path(e), "structure", e["msg"]) for e in exc.errors()]
        raise _Refused(422, "invalid-request", issues=issues) from None


def _texts(values: dict, required: tuple = ()) -> None:
    """Single-line text without a secret shape; REQUIRED keys non-blank. Never echoes a value."""
    issues = []
    for k, value in values.items():
        if value is None:
            continue
        if k in required and not has_text(value):
            issues.append(_issue(f"$.{k}", "required", "must not be blank"))
            continue
        try:
            v.check_text(value)
        except v.ValidationError as exc:
            issues.append(_issue(f"$.{k}", exc.kind, exc.reason))
            continue
        if secret_guard.is_secret_value(value):
            issues.append(_issue(f"$.{k}", "secret", "secret-shaped value"))
    if issues:
        raise _Refused(422, "invalid-request", issues=issues)


def _ts() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


TS_FORMAT = "%Y-%m-%dT%H:%M:%SZ"
TS_SKEW = dt.timedelta(seconds=120)


def _utc(text: object) -> dt.datetime | None:
    if not isinstance(text, str) or len(text) != len("2000-01-01T00:00:00Z"):
        return None
    try:
        return dt.datetime.strptime(text, TS_FORMAT).replace(tzinfo=dt.UTC)
    except ValueError:
        return None


def _check_ts(given: str | None) -> None:
    """B16: a queued relock's ts must be a real UTC second (else 422). B18:l1: a ts later than now + TS_SKEW
    (a local clock ahead) is not refused - _relock_ts journals the route's now instead, so replays work."""
    if given is None:
        return
    if _utc(given) is None:
        raise _Refused(422, "invalid-request", issues=[_issue("$.ts", "structure", "a past UTC second")])


def _relock_ts(given: str | None, unlocked_at: object) -> str:
    """The ts of a relock line: the queued GIVEN ts when it is not older than the unlock it ends (the replay
    then journals the local line itself, same natural key); otherwise now - also when the stored unlock time
    is not a UTC second (B18:l1: the given ts cannot be bounded from below) or the given ts is in the future.
    """
    when, since = _utc(given), _utc(unlocked_at)
    if when is None or since is None or when < since or when > dt.datetime.now(dt.UTC) + TS_SKEW:
        return _ts()
    return given


def _host(conn, name: str) -> tuple[int, str]:
    host = mentions.resolve(conn, name)
    if host is None:
        raise _Refused(404, "host-not-found")
    return host


def _state(conn, hid: int) -> tuple[str, str | None, int]:
    row = conn.execute(
        "SELECT state, unlocked_for, lock_seq FROM host_lock WHERE host_id = %s", (hid,)
    ).fetchone()
    return row if row is not None else ("LOCKED", None, 0)


def next_natural_key(conn, line: dict) -> str:
    """sha256(canonical LINE) + ":" + (the highest stored n of that digest + 1) - B9:r7: a pushed key may
    leave a gap (digest:2 without digest:1), so count(*) + 1 could collide. Callers hold LOCK_TX."""
    digest = hashlib.sha256(canonical(line).encode("utf-8")).hexdigest()
    n = conn.execute(
        "SELECT coalesce(max(split_part(natural_key, ':', 2)::bigint), 0) FROM lock_audit"
        " WHERE natural_key LIKE %s",
        (digest + ":%",),
    ).fetchone()[0]
    return f"{digest}:{n + 1}"


def _audit_columns(line: dict, nkey: str) -> dict:
    audit = {col: line.get(key) for key, col in COLUMN_KEYS.items()}
    return audit | {
        "details": {k: x for k, x in line.items() if k not in COLUMN_KEYS},
        "key_order": list(line),
        "source": "api",
        "natural_key": nkey,
    }


def journal(conn, line: dict) -> str:
    """Append a host-less journal LINE (source api, host_id NULL) - the exception-add / -update / -remove
    rows of the exception routes (B9-D1). Takes LOCK_TX itself; returns the natural key."""
    conn.execute(LOCK_TX)
    nkey = next_natural_key(conn, line)
    a = _audit_columns(line, nkey)
    conn.execute(
        "INSERT INTO lock_audit (ts_text, action, host_text, by_user, task, authorization_text,"
        " previous_state, previous_task, exception_id, host_id, details, key_order, source, natural_key)"
        " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, NULL, %s, %s, %s, %s)",
        (
            *(a[c] for c in COLUMN_KEYS.values()),
            Jsonb(a["details"]),
            a["key_order"],
            a["source"],
            a["natural_key"],
        ),
    )
    return nkey


def _change(conn, hid: int, name: str, new: tuple, line: dict) -> dict:
    """msm_lock_change: NEW = (state, unlocked_for, unlocked_by_text, unlocked_at_text) + the journal LINE."""
    nkey = next_natural_key(conn, line)
    audit = _audit_columns(line, nkey)
    state, seq = conn.execute(
        "SELECT * FROM msm_lock_change(%s, %s, %s, %s, %s, %s)", (hid, *new, Jsonb(audit))
    ).fetchone()
    return {"host": name, "state": state, "lock_seq": seq, "changed": True, "line": line, "natural_key": nkey}


def _relock(
    conn, hid: int, name: str, by: str, reason: str | None, every: bool = False, ts: str | None = None
) -> dict:
    state, task, seq = _state(conn, hid)
    if state == "LOCKED":
        return {"host": name, "state": state, "lock_seq": seq, "changed": False}
    row = conn.execute("SELECT unlocked_at_text FROM host_lock WHERE host_id = %s", (hid,)).fetchone()
    line = {
        "ts": _relock_ts(ts, row[0] if row else None),
        "action": "relock",
        "host": name,
        "by": by,
        "previous_state": state,
    }
    if task is not None:
        line["previous_task"] = task
    if every:
        line["all"] = True
    if reason is not None:
        line["reason"] = reason
    return _change(conn, hid, name, ("LOCKED", None, None, None), line)


def _run(fn):
    try:
        return fn()
    except _Refused as exc:
        return exc.response
    except psycopg.errors.NoDataFound:  # msm_lock_change: the host vanished meanwhile
        return JSONResponse({"error": "host-not-found"}, status_code=404)
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException) as exc:
        return db_error(exc)
    except RecursionError:
        return JSONResponse(
            {"error": "invalid-request", "issues": [_issue("$", "structure", "too deep")]}, 422
        )


# ------------------------------------------------------------------------------------------- routes


@router.get("/lock", summary="Lock state of every host")
def get_lock(request: Request) -> dict:
    with request.app.state.db.connection() as conn:
        conn.execute("SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ")
        rows = conn.execute(
            "SELECT h.name, coalesce(l.state, 'LOCKED'), l.unlocked_for, l.unlocked_by_text,"
            " l.unlocked_at_text, coalesce(l.lock_seq, 0)"
            " FROM host h LEFT JOIN host_lock l ON l.host_id = h.id ORDER BY h.name"
        ).fetchall()
    keys = ("host", "state", "unlocked_for", "unlocked_by_text", "unlocked_at", "lock_seq")
    return {"default_state": "LOCKED", "hosts": [dict(zip(keys, r, strict=True)) for r in rows]}


@router.post("/hosts/{name}/lock/unlock", summary="Unlock a host for a task (authorization verbatim)")
def unlock(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(UnlockBody, body)
        _texts(data, required=("task", "authorization", "by"))
        with request.app.state.db.connection() as conn:
            conn.execute(LOCK_TX)
            hid, real = _host(conn, name)
            state, task, _seq = _state(conn, hid)
            ts = _ts()
            line = {
                "ts": ts,
                "action": "unlock",
                "host": real,
                "by": data["by"] or "api",
                "task": data["task"],
                "authorization": data["authorization"],
                "previous_state": state,
            }
            if state != "LOCKED" and task is not None:
                line["previous_task"] = task
            return _change(conn, hid, real, ("UNLOCKED", data["task"], data["authorization"], ts), line)

    return _run(write)


@router.post("/hosts/{name}/lock/relock", summary="Relock a host")
def relock(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(RelockBody, body)
        ts = data.pop("ts")
        _check_ts(ts)
        _texts(data, required=("by",))
        with request.app.state.db.connection() as conn:
            conn.execute(LOCK_TX)
            hid, real = _host(conn, name)
            return _relock(conn, hid, real, data["by"], data["reason"], ts=ts)

    return _run(write)


STEP_ERRORS = (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException)


def _relock_one(conn, hid: int, name: str, by: str, reason: str | None) -> dict:
    """One relock-all step in its own savepoint (B9:r8: best effort per host). A host that vanished
    meanwhile or a database error of this step is reported in the result list ({host, changed: false,
    error}); the other hosts are relocked anyway, and the route never answers host-not-found."""
    try:
        with conn.transaction():
            return _relock(conn, hid, name, by, reason, every=True)
    except psycopg.errors.NoDataFound:
        return {"host": name, "changed": False, "error": "host-not-found"}
    except STEP_ERRORS as exc:
        return {"host": name, "changed": False, "error": "db-error", "sqlstate": exc.sqlstate}


@router.post("/lock/relock-all", summary="Relock every UNLOCKED host")
def relock_all(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(RelockBody, body)
        _check_ts(data.pop("ts"))  # accepted for the queue format; relock-all lines carry the route's now
        _texts(data, required=("by",))
        with request.app.state.db.connection() as conn:
            conn.execute(LOCK_TX)
            hosts = conn.execute(
                "SELECT h.id, h.name FROM host h JOIN host_lock l ON l.host_id = h.id"
                " WHERE l.state = 'UNLOCKED' ORDER BY h.name"
            ).fetchall()
            done = [_relock_one(conn, hid, real, data["by"], data["reason"]) for hid, real in hosts]
        return {"relocked": done}

    return _run(write)


def _key_ok(key: str) -> bool:
    try:
        v.check_text(key)
    except v.ValidationError:
        return False
    return not secret_guard.is_secret_value(key)


def _check_line(i: int, entry: dict) -> list[dict]:
    p = f"$.lines[{i}]"
    line, nkey = entry["line"], entry["natural_key"]
    issues = []
    for key in ("ts", "action"):
        if not isinstance(line.get(key), str) or not line[key]:
            issues.append(_issue(f"{p}.line.{key}", "required", "a non-empty string"))
    for key in COLUMN_KEYS:
        if line.get(key) is not None and not isinstance(line[key], str):
            issues.append(_issue(f"{p}.line.{key}", "structure", "must be a string"))

    def leaves(value: object, path: str, free: bool) -> None:
        if isinstance(value, str):
            try:
                v.check_journal_text(value) if free else v.check_text(value)  # B16-D1 (b)
            except v.ValidationError as exc:
                issues.append(_issue(path, exc.kind, exc.reason))
        elif isinstance(value, list):
            for j, item in enumerate(value):
                leaves(item, f"{path}[{j}]", free)
        elif isinstance(value, dict):
            for k, item in value.items():
                if not _key_ok(k):  # B9:r6: a bad or secret-shaped key is reported at the parent path
                    issues.append(_issue(path, "key", "a key is not single-line text or is secret-shaped"))
                    continue
                leaves(item, f"{path}.{k}", free)

    for key, item in line.items():
        if not _key_ok(key):
            issues.append(_issue(f"{p}.line", "key", "a key is not single-line text or is secret-shaped"))
            continue
        leaves(item, f"{p}.line.{key}", key not in IDENTIFIER_KEYS)
    try:
        secret_guard.check(line, f"{p}.line")
    except secret_guard.SecretRejected as exc:
        issues.append(_issue(exc.path, "secret", "secret-shaped value"))
    m = NATURAL_KEY_RE.fullmatch(nkey)
    if not m or (not issues and m.group(1) != hashlib.sha256(canonical(line).encode("utf-8")).hexdigest()):
        issues.append(_issue(f"{p}.natural_key", "natural_key", "must be sha256(canonical line):n"))
    return issues


@router.post("/lock/audit", summary="Push local audit.log lines (idempotent by natural_key)")
def push_audit(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        entries = _parse(AuditPush, body)["lines"]
        issues = [x for i, e in enumerate(entries) for x in _check_line(i, e)]
        if issues:
            raise _Refused(422, "invalid-audit", issues=issues)
        stored = known = 0
        with request.app.state.db.connection() as conn:
            conn.execute(LOCK_TX)
            for e in entries:
                line = e["line"]
                host = mentions.resolve(conn, line["host"]) if isinstance(line.get("host"), str) else None
                cols = {col: line.get(key) for key, col in COLUMN_KEYS.items()}
                row = conn.execute(
                    "INSERT INTO lock_audit (ts_text, action, host_text, by_user, task, authorization_text,"
                    " previous_state, previous_task, exception_id, host_id, details, key_order, source,"
                    " natural_key) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, 'local', %s)"
                    " ON CONFLICT (natural_key) DO NOTHING RETURNING seq",
                    (
                        *(cols[c] for c in COLUMN_KEYS.values()),
                        host[0] if host else None,
                        Jsonb({k: x for k, x in line.items() if k not in COLUMN_KEYS}),
                        list(line),
                        e["natural_key"],
                    ),
                ).fetchone()
                if row is None:
                    known += 1
                else:
                    stored += 1
        return {"stored": stored, "known": known}

    return _run(write)


@router.post("/lock/audit/known", summary="The subset of natural keys the database holds")
def known_audit(request: Request, body: dict = Body(...)):  # noqa: B008
    def read():
        keys = _parse(KnownBody, body)["natural_keys"]
        with request.app.state.db.connection() as conn:
            conn.execute("SET TRANSACTION READ ONLY")
            have = {
                r[0]
                for r in conn.execute(
                    "SELECT natural_key FROM lock_audit WHERE natural_key = ANY(%s)", (keys,)
                )
            }
        return {"known": [k for k in dict.fromkeys(keys) if k in have]}

    return _run(read)
