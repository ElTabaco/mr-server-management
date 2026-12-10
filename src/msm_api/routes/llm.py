"""LLM endpoints (plan 1.6 LLM record contract, A1, e8, c2-a1). Records travel in the tagged wire form
(msm_inventory.yamltags); split and rebuild happen ONLY in msm_inventory.llm_record (no transform here).

- GET /v1/llm-registry -> {"document": {"servers": {record_name: record}} (records in sort_order),
  "revisions": {record_name: revision}}.
- GET /v1/llm/{record_name} -> the tagged record + ETag "<revision>"; unknown -> 404 record-not-found.
- PUT /v1/llm/{record_name} {record, authorization?}: If-Match required (missing -> 428, not the current
  revision -> 409 revision-mismatch; If-Match is compared strongly - a weak W/ tag never matches). Clearing
  state.workload_lock (true -> false, null or an absent key / absent `state`; the owner's layout, B14:g2) or
  changing state.authorized_workload needs an `authorization` with a letter or digit (else 422
  authorization-required) - except the PUT that takes the lock (workload_lock not true -> true) setting a
  workload where none was set (B16:g5, the live `lock --workload`); `state` must be a mapping,
  workload_lock null or a boolean, authorized_workload
  null or text with a letter or digit - any other value is 422 invalid-record (B9:r1); each such
  change is recorded as an event (kind llm-authorization, host of the record, detail {record_name, field,
  authorization: verbatim}) - not part of the record. Answer: the stored record + ETag "<revision + 1>".
- POST /v1/llm {record_name, host, record} -> 201 + ETag "1"; record_name taken -> 409 exists; host = name or
  alias of an existing host, else 404 host-missing; the host already has a record -> 409 host-has-record;
  sort_order = max + 10.
- Storage: llm_record.split(record) -> llm_server columns (all of them; absent = NULL), checklist, layout;
  hardware / os_info columns the record maps are upserted (values the record does not carry stay - population
  owns them), a new or changed value gets the api source stamp (c2-e5); llm-history events are replaced when
  they differ. GET rebuilds from the same tables, so a value edited in hardware appears via its $ref.
- Checks before the database (422 invalid-record, paths only): the record is a mapping, its tags are well
  formed and canonical (to_tagged(to_native(r)) == r), llm_record.split accepts it, every column value and
  history text is single-line text, secret_guard finds nothing; record_name follows the name rule.
"""

from __future__ import annotations

import datetime as dt

import psycopg
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse
from psycopg import sql
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, ValidationError

from msm_api import mentions
from msm_api.errors import db_error
from msm_api.routes.lock import has_text, loc_path
from msm_inventory import llm_record, secret_guard, yamltags
from msm_inventory import validate as v

router = APIRouter(tags=["llm"])

LLM_COLS = (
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
FACT_COLS = {
    "hardware": ("vendor", "model", "cpu", "cpu_cores", "cpu_threads", "memory_mb", "gpu", "arch"),
    "os_info": ("os_name", "os_version", "kernel", "arch"),
}
AUTH_KIND = "llm-authorization"
_COLS = sql.SQL(", ").join(map(sql.Identifier, LLM_COLS))
SELECT_ROW = sql.SQL(
    "SELECT host_id, record_name, revision, sort_order, checklist, layout, {} FROM llm_server"
    " WHERE record_name = %s"
).format(_COLS)
UPDATE_ROW = sql.SQL(
    "UPDATE llm_server SET {}, checklist = %s, layout = %s, revision = revision + 1 WHERE host_id = %s"
).format(sql.SQL(", ").join(sql.SQL("{} = %s").format(sql.Identifier(c)) for c in LLM_COLS))
INSERT_ROW = sql.SQL(
    "INSERT INTO llm_server (host_id, record_name, sort_order, revision, {}, checklist, layout)"
    " VALUES (%s, %s, %s, 1, {}, %s, %s)"
).format(_COLS, sql.SQL(", ").join(sql.Placeholder() * len(LLM_COLS)))


class _Refused(Exception):
    def __init__(self, status: int, error: str, **extra) -> None:
        super().__init__(error)
        self.response = JSONResponse({"error": error, **extra}, status_code=status)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PutBody(_Strict):
    record: object
    authorization: str | None = None


class PostBody(_Strict):
    record_name: str
    host: str
    record: object


def _issue(path: str, kind: str, reason: str) -> dict:
    return {"path": path, "kind": kind, "reason": reason}


def _parse(model, body: object) -> dict:
    if not isinstance(body, dict):
        raise _Refused(422, "invalid-request", issues=[_issue("$", "structure", "an object")])
    try:
        return model.model_validate(body).model_dump()
    except ValidationError as exc:
        issues = [_issue(loc_path(e), "structure", e["msg"]) for e in exc.errors()]
        raise _Refused(422, "invalid-request", issues=issues) from None


def _bad(path: str, kind: str, reason: str) -> _Refused:
    return _Refused(422, "invalid-record", issues=[_issue(path, kind, reason)])


def _split(record: object) -> dict:
    """The record checks of the module docstring; returns llm_record.split(record)."""
    if not isinstance(record, dict):
        raise _bad("$.record", "structure", "a record must be a mapping")
    try:
        if yamltags.to_tagged(yamltags.to_native(record)) != record:
            raise _bad("$.record", "tag", "not in the canonical tagged form")
        parts = llm_record.split(record)
    except (yamltags.TagError, llm_record.RecordError, TypeError):
        raise _bad("$.record", "tag", "not a valid tagged LLM record") from None
    try:
        secret_guard.check(record, "$.record")
    except secret_guard.SecretRejected as exc:
        raise _bad(exc.path, "secret", "secret-shaped value") from None
    _check_lock(record)
    for table, cols in parts["columns"].items():
        for col, value in cols.items():
            if isinstance(value, str):
                try:
                    v.check_text(value)
                except v.ValidationError as exc:
                    raise _bad(f"$.record({table}.{col})", exc.kind, exc.reason) from None
    for e in parts["events"]:
        for key in ("at_text", "action"):
            if e.get(key) is not None:
                try:
                    v.check_text(e[key])
                except v.ValidationError as exc:
                    raise _bad(f"$.record.{e['detail']['path']}", exc.kind, exc.reason) from None
    return parts


def _check_lock(record: dict) -> None:
    """B9:r1 / B14:g2: the workload lock is the `state` mapping of the owner's server-registry layout. `state`
    is absent or a mapping; state.workload_lock is absent, JSON null or a boolean; state.authorized_workload
    is absent, JSON null or text with a letter or digit - no other value, so a clear is always
    recognisable."""
    if "state" not in record:
        return
    state = record["state"]
    if not isinstance(state, dict) or "$yaml" in state:
        raise _bad("$.record.state", "structure", "must be a mapping")
    lock = state.get("workload_lock")
    if lock is not None and not isinstance(lock, bool):
        raise _bad("$.record.state.workload_lock", "structure", "null or a boolean")
    value = state.get("authorized_workload")
    if value is not None and not (isinstance(value, str) and has_text(value)):
        raise _bad("$.record.state.authorized_workload", "structure", "null or text with a letter or digit")


def _stamp(request: Request) -> dict:
    route = getattr(request.scope.get("route"), "path", "")
    at = dt.datetime.now(dt.UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return {"kind": "api", "ref": f"api:{request.method} /v1{route}:{request.state.request_id}", "at": at}


def _etag(revision: int) -> dict:
    return {"ETag": f'"{revision}"'}


# ------------------------------------------------------------------------------------------- read


def _row(conn, record_name: str, lock: bool = False) -> dict | None:
    query = SELECT_ROW + sql.SQL(" FOR UPDATE") if lock else SELECT_ROW
    cur = conn.execute(query, (record_name,))
    row = cur.fetchone()
    return dict(zip([d.name for d in cur.description], row, strict=True)) if row else None


def _facts(conn, table: str, hid: int, lock: bool = False) -> dict | None:
    cols = FACT_COLS[table]
    query = {
        "hardware": (
            "SELECT vendor, model, cpu, cpu_cores, cpu_threads, memory_mb, gpu, arch, sources FROM hardware"
        ),
        "os_info": "SELECT os_name, os_version, kernel, arch, sources FROM os_info",
    }[table]
    query += " WHERE host_id = %s" + (
        " FOR UPDATE" if lock else ""
    )  # B9:r10: write path reads under a row lock
    row = conn.execute(query, (hid,)).fetchone()
    return dict(zip((*cols, "sources"), row, strict=True)) if row else None


def _events(conn, hid: int) -> list[dict]:
    cur = conn.execute(
        "SELECT kind, ord, detail, at_text, action FROM event WHERE host_id = %s AND kind = %s"
        " ORDER BY ord, id",
        (hid, llm_record.HISTORY_KIND),
    )
    return [dict(zip(("kind", "ord", "detail", "at_text", "action"), r, strict=True)) for r in cur.fetchall()]


def _record(conn, row: dict) -> dict:
    hid = row["host_id"]
    columns = {"llm_server": {c: row[c] for c in LLM_COLS if row[c] is not None}}
    for table, cols in FACT_COLS.items():
        facts = _facts(conn, table, hid) or {}
        columns[table] = {c: facts[c] for c in cols if facts.get(c) is not None}
    parts = {
        "columns": columns,
        "layout": row["layout"],
        "checklist": row["checklist"],
        "events": _events(conn, hid),
    }
    try:
        return llm_record.rebuild(parts)
    except llm_record.RecordError as exc:
        raise _Refused(409, "record-broken", detail=str(exc)) from None


READ_TX = "SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ"


@router.get("/llm-registry", summary="The LLM registry document (tagged) + revisions")
def get_registry(request: Request):
    try:
        with request.app.state.db.connection() as conn:
            conn.execute(READ_TX)
            names = [
                r[0]
                for r in conn.execute("SELECT record_name FROM llm_server ORDER BY sort_order, record_name")
            ]
            rows = [_row(conn, n) for n in names]
            servers = {r["record_name"]: _record(conn, r) for r in rows}
    except _Refused as exc:
        return exc.response
    return {"document": {"servers": servers}, "revisions": {r["record_name"]: r["revision"] for r in rows}}


@router.get("/llm/{record_name}", summary="One LLM record (tagged) with ETag")
def get_record(request: Request, record_name: str):
    try:
        with request.app.state.db.connection() as conn:
            conn.execute(READ_TX)
            row = _row(conn, record_name)
            if row is None:
                raise _Refused(404, "record-not-found")
            record = _record(conn, row)
    except _Refused as exc:
        return exc.response
    return JSONResponse(record, headers=_etag(row["revision"]))


# ------------------------------------------------------------------------------------------- write


def _write_facts(conn, hid: int, columns: dict, stamp: dict) -> None:
    """Upsert the hardware / os_info values the record maps; identifiers come from FACT_COLS only."""
    for table, cols in FACT_COLS.items():
        new = {c: columns[table][c] for c in cols if c in columns[table]}
        if not new:
            continue
        old = _facts(conn, table, hid, lock=True)
        if old is None:
            query = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
                sql.Identifier(table),
                sql.SQL(", ").join(map(sql.Identifier, ("host_id", *new, "sources"))),
                sql.SQL(", ").join(sql.Placeholder() * (len(new) + 2)),
            )
            conn.execute(query, (hid, *new.values(), Jsonb(dict.fromkeys(new, stamp))))
            continue
        changed = {c: x for c, x in new.items() if old[c] != x}
        if not changed:
            continue
        sources = (old["sources"] or {}) | dict.fromkeys(changed, stamp)
        query = sql.SQL("UPDATE {} SET {}, sources = %s WHERE host_id = %s").format(
            sql.Identifier(table),
            sql.SQL(", ").join(sql.SQL("{} = %s").format(sql.Identifier(c)) for c in changed),
        )
        conn.execute(query, (*changed.values(), Jsonb(sources), hid))


def _write_events(conn, hid: int, events: list[dict], stamp_ref: str) -> None:
    keys = ("kind", "ord", "detail", "at_text", "action")
    new = [{k: e.get(k) for k in keys} for e in events]
    if _events(conn, hid) == new:
        return
    conn.execute("DELETE FROM event WHERE host_id = %s AND kind = %s", (hid, llm_record.HISTORY_KIND))
    for e in new:
        conn.execute(
            "INSERT INTO event (host_id, kind, ord, detail, at_text, action, source)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (hid, e["kind"], e["ord"], Jsonb(e["detail"]), e["at_text"], e["action"], stamp_ref),
        )


def _llm_values(parts: dict) -> tuple:
    cols = parts["columns"]["llm_server"]
    return (*(cols.get(c) for c in LLM_COLS), Jsonb(parts["checklist"]), Jsonb(parts["layout"]))


def _lock_value(record: dict, key: str) -> object:
    state = record.get("state")
    return state.get(key) if isinstance(state, dict) else None


def _authorization_needed(old: dict, new: dict) -> list[tuple[str, str]]:
    """_check_lock ran on NEW: workload_lock true -> anything else is a clear (B14:g2)."""
    needed = []
    if _lock_value(old, "workload_lock") is True and _lock_value(new, "workload_lock") is not True:
        needed.append(("state.workload_lock", "workload-lock-clear"))
    # B16:g5: the PUT that TAKES the lock (not true -> true) may set the workload when none was set - the
    # live `server-registry lock NAME ... --workload W` (it has no --authorization option)
    takes_lock = _lock_value(old, "workload_lock") is not True and _lock_value(new, "workload_lock") is True
    old_workload, new_workload = (
        _lock_value(old, "authorized_workload"),
        _lock_value(new, "authorized_workload"),
    )
    if old_workload != new_workload and not (takes_lock and old_workload is None):
        needed.append(("state.authorized_workload", "authorized-workload-change"))
    return needed


def _authorization(text: str | None) -> str:
    if text is None or not has_text(text):
        raise _Refused(
            422,
            "authorization-required",
            detail="clearing workload_lock or changing authorized_workload needs a non-blank authorization",
        )
    try:
        v.check_text(text)
    except v.ValidationError as exc:
        raise _Refused(
            422, "invalid-request", issues=[_issue("$.authorization", exc.kind, exc.reason)]
        ) from None
    if secret_guard.is_secret_value(text):
        raise _Refused(
            422, "invalid-request", issues=[_issue("$.authorization", "secret", "secret-shaped value")]
        )
    return text


def _if_match(request: Request) -> str:
    raw = request.headers.get("if-match")
    if raw is None:
        raise _Refused(428, "if-match-required", detail="send If-Match with the ETag of the last GET")
    raw = raw.strip()
    if raw.startswith("W/"):  # B9:r10: If-Match uses the strong comparison - a weak tag never matches
        return ""
    return raw.strip('"')


def _run(fn):
    try:
        return fn()
    except _Refused as exc:
        return exc.response
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException) as exc:
        return db_error(exc)
    except RecursionError:
        return JSONResponse(
            {"error": "invalid-record", "issues": [_issue("$", "structure", "too deep")]}, 422
        )


@router.put("/llm/{record_name}", summary="Replace an LLM record (If-Match: the current revision)")
def put_record(request: Request, record_name: str, body: dict = Body(...)):  # noqa: B008
    stamp = _stamp(request)

    def write():
        data = _parse(PutBody, body)
        etag = _if_match(request)
        parts = _split(data["record"])
        with request.app.state.db.connection() as conn:
            row = _row(conn, record_name, lock=True)
            if row is None:
                raise _Refused(404, "record-not-found")
            if etag != str(row["revision"]):
                raise _Refused(409, "revision-mismatch", revision=row["revision"])
            old = _record(conn, row)
            needed = _authorization_needed(old, data["record"])
            text = _authorization(data["authorization"]) if needed else None
            hid = row["host_id"]
            conn.execute(UPDATE_ROW, (*_llm_values(parts), hid))
            _write_facts(conn, hid, parts["columns"], stamp)
            _write_events(conn, hid, parts["events"], stamp["ref"])
            for field, action in needed:
                conn.execute(
                    "INSERT INTO event (host_id, kind, action, detail, source) VALUES (%s, %s, %s, %s, %s)",
                    (
                        hid,
                        AUTH_KIND,
                        action,
                        Jsonb({"record_name": record_name, "field": field, "authorization": text}),
                        stamp["ref"],
                    ),
                )
            row = _row(conn, record_name)
            record = _record(conn, row)
        return JSONResponse(record, headers=_etag(row["revision"]))

    return _run(write)


@router.post("/llm", status_code=201, summary="Create an LLM record for an existing host")
def create_record(request: Request, body: dict = Body(...)):  # noqa: B008
    stamp = _stamp(request)

    def write():
        data = _parse(PostBody, body)
        try:
            v.check_record_name(data["record_name"])
        except v.ValidationError as exc:
            raise _Refused(
                422, "invalid-request", issues=[_issue("$.record_name", exc.kind, exc.reason)]
            ) from None
        parts = _split(data["record"])
        with request.app.state.db.connection() as conn:
            conn.execute("SELECT pg_advisory_xact_lock(hashtext('msm.llm'))")
            if conn.execute(
                "SELECT 1 FROM llm_server WHERE record_name = %s", (data["record_name"],)
            ).fetchone():
                raise _Refused(409, "exists")
            host = mentions.resolve(conn, data["host"])
            if host is None:
                raise _Refused(404, "host-missing")
            hid = host[0]
            if conn.execute("SELECT 1 FROM llm_server WHERE host_id = %s", (hid,)).fetchone():
                raise _Refused(409, "host-has-record")
            order = conn.execute("SELECT coalesce(max(sort_order), 0) + 10 FROM llm_server").fetchone()[0]
            conn.execute(INSERT_ROW, (hid, data["record_name"], order, *_llm_values(parts)))
            _write_facts(conn, hid, parts["columns"], stamp)
            _write_events(conn, hid, parts["events"], stamp["ref"])
            record = _record(conn, _row(conn, data["record_name"]))
        return JSONResponse(record, status_code=201, headers=_etag(1))

    return _run(write)
