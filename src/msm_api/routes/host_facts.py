"""PUT /v1/hosts/{name}/facts (T38, plan 1.9 population, c2-e5): the typed fact tables of a host - hardware,
os_info, storage_volume, disk (P2-D8) - which the host routes do not write.

Body: {"hardware"?: {<column>: value, ..., "sources"?: {<column>: Source}}, "os"?: {...},
"storage"?: [{mount, fs, size_bytes, export_rule, purpose, sources?}, ...], "disks"?: [{name, model,
size_bytes, kind, transport, rotational, sources?}, ...] (P2-D8), "interfaces"?: [the host's full
interface list, as PATCH /v1/hosts/{name} takes it]} - every part in ONE transaction (B16:s1): any refusal
(422 of a part, or the host route's answer for `interfaces`) leaves nothing written.
hardware / os are MERGED onto the stored row (a given column replaces the stored value; JSON null clears it
and its source); storage, when given, replaces the host's volumes, and disks, when given, replaces the host's
disks (kind one of ssd, hdd, nvme, sd, emmc, usb, unknown; size_bytes a positive integer; rotational a
boolean; a device name at most once). A new or changed value takes the client's source, else the api stamp;
an unchanged value keeps its stored source unless the client sends a different one (re-stamp). Columns come
from a fixed allow-list (never from input keys); text values pass validate.check_text and the secret guard.
Answer: the host as GET /v1/hosts/{name}. Unknown host -> 404 host-not-found; a bad body -> 422 invalid-facts.
I14:r15: the host routes' shape limits (hosts.LIMITS) are checked on the WHOLE body first - before any part is
validated or the database is touched (422 invalid-facts, path '$', a fixed reason, nothing echoed).
"""

from __future__ import annotations

from fastapi import APIRouter, Body, Request
from psycopg import sql
from psycopg.types.json import Jsonb

from msm_api import mentions, shape, snapshot_io
from msm_api.models import Source
from msm_api.routes import hosts
from msm_api.routes.resources import _db, _issue, _Refused, _run, _secrets, _stamp
from msm_inventory import snapshot
from msm_inventory import validate as v

router = APIRouter(tags=["hosts"])

TABLES = {  # body key -> (table, columns, integer columns); fixed allow-list
    "hardware": ("hardware", snapshot_io.HW_COLS, ("cpu_cores", "cpu_threads", "memory_mb")),
    "os": ("os_info", snapshot_io.OS_COLS, ()),
}
STORAGE_INTS = ("size_bytes",)
DISK_INTS = ("size_bytes",)
DISK_BOOLS = ("rotational",)
ERROR = "invalid-facts"


def _check_value(path: str, col: str, value: object, ints: tuple, bools: tuple = ()) -> None:
    if value is None:
        return
    if col in bools:
        if not isinstance(value, bool):
            raise _Refused(422, ERROR, issues=[_issue(path, "structure", "a boolean or null")])
        return
    if col in ints:
        if not (isinstance(value, int) and not isinstance(value, bool) and value > 0):
            raise _Refused(422, ERROR, issues=[_issue(path, "structure", "a positive integer")])
        return
    if not isinstance(value, str):
        raise _Refused(422, ERROR, issues=[_issue(path, "structure", "text or null")])
    try:
        v.check_text(value)
    except v.ValidationError as exc:
        raise _Refused(422, ERROR, issues=[_issue(path, exc.kind, exc.reason)]) from None
    _secrets(value, ERROR, path)


def _sources(path: str, given: object, cols: tuple) -> dict:
    if given is None:
        return {}
    if not isinstance(given, dict):
        raise _Refused(422, ERROR, issues=[_issue(f"{path}.sources", "structure", "an object")])
    out = {}
    for col, src in given.items():
        if col not in cols:
            raise _Refused(422, ERROR, issues=[_issue(f"{path}.sources", "structure", "unknown column")])
        try:
            out[col] = Source.model_validate(src).model_dump()
        except ValueError:
            raise _Refused(
                422, ERROR, issues=[_issue(f"{path}.sources.{col}", "structure", "a source")]
            ) from None
    return out


def _part(path: str, part: object, cols: tuple, ints: tuple, bools: tuple = ()) -> tuple[dict, dict]:
    if not isinstance(part, dict):
        raise _Refused(422, ERROR, issues=[_issue(path, "structure", "an object")])
    values = {k: val for k, val in part.items() if k != "sources"}
    unknown = sorted(set(values) - set(cols))
    if unknown:
        raise _Refused(422, ERROR, issues=[_issue(path, "structure", "unknown column")])
    for col, value in values.items():
        _check_value(f"{path}.{col}", col, value, ints, bools)
    srcs = _sources(path, part.get("sources"), cols)
    for col in srcs:
        if values.get(col) is None:
            raise _Refused(422, ERROR, issues=[_issue(f"{path}.sources.{col}", "reference", "no value set")])
    return values, srcs


def _merge(old: dict | None, values: dict, client: dict, stamp: dict, cols: tuple) -> tuple[dict, dict]:
    old = old or {}
    row = {c: old.get(c) for c in cols}
    sources = dict(old.get("sources") or {})
    for col, value in values.items():
        if value is None:
            row[col] = None
            sources.pop(col, None)
            continue
        changed = row[col] != value
        row[col] = value
        if col in client and (changed or client[col] != sources.get(col)):
            sources[col] = client[col]
        elif changed:
            sources[col] = stamp
    return row, {c: s for c, s in sources.items() if row.get(c) is not None}


def _write_row(conn, table: str, cols: tuple, hid: int, row: dict, sources: dict) -> None:
    names = [sql.Identifier(c) for c in ("host_id", *cols, "sources")]  # fixed allow-list identifiers
    query = sql.SQL(
        "INSERT INTO {t} ({cols}) VALUES ({vals}) ON CONFLICT (host_id) DO UPDATE SET {sets}"
    ).format(
        t=sql.Identifier(table),
        cols=sql.SQL(", ").join(names),
        vals=sql.SQL(", ").join(sql.Placeholder() for _ in names),
        sets=sql.SQL(", ").join(
            sql.SQL("{c} = EXCLUDED.{c}").format(c=sql.Identifier(c)) for c in (*cols, "sources")
        ),
    )
    conn.execute(query, (hid, *(row[c] for c in cols), Jsonb(sources)))


def _host(conn, hid: int) -> dict | None:
    """The host as GET /v1/hosts/{name}, built from its own rows (PERF-1, snapshot_io.export_host)."""
    return snapshot_io.export_host(conn, hid)


@router.put(
    "/hosts/{name}/facts",
    summary="Merge hardware / os facts and replace storage volumes and disks of a host",
    description=(
        "Body: any of `hardware` and `os` (objects, merged), `storage` and `disks` (lists, each replaces the"
        " host's list) and `interfaces` (the full list), in one transaction. A disk: `name`, `model`,"
        " `size_bytes` (positive integer), `kind` (ssd, hdd, nvme, sd, emmc, usb, unknown), `transport`,"
        " `rotational` (boolean), each nullable but at least one set, plus optional `sources` per column; a"
        " device name at most once. 422 invalid-facts for anything else; 404 host-not-found."
    ),
)
def put_facts(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    stamp = _stamp(request)

    def write():
        if not isinstance(body, dict) or not body or set(body) - {*TABLES, "storage", "disks", "interfaces"}:
            raise _Refused(
                422,
                ERROR,
                issues=[_issue("$", "structure", "hardware, os, storage, disks and/or interfaces")],
            )
        too_big = shape.refusal(body, hosts.LIMITS)  # I14:r15: the whole body, before any part or the DB
        if too_big:
            raise _Refused(422, ERROR, issues=[_issue("$", "structure", too_big)])
        with _db(request) as conn:
            found = mentions.resolve(conn, name)
            if found is None:
                raise _Refused(404, "host-not-found")
            hid = found[0]
            locked = conn.execute("SELECT name FROM host WHERE id = %s FOR UPDATE", (hid,)).fetchone()
            if locked is None:  # REL-3: deleted between resolve and the row lock
                raise _Refused(404, "host-not-found")
            current = locked[0]
            old = _host(conn, hid) or {}
            for key, (table, cols, ints) in TABLES.items():
                if key in body:
                    values, client = _part(f"$.{key}", body[key], cols, ints)
                    row, sources = _merge(old.get(key), values, client, stamp, cols)
                    _write_row(conn, table, cols, hid, row, sources)
            if "storage" in body:
                _storage(conn, hid, body["storage"], stamp)
            if "disks" in body:
                _disks(conn, hid, body["disks"], stamp)
            if "interfaces" in body:  # B16:s1: the host's interface list, same transaction (PATCH rules)
                try:
                    return hosts.update_in(conn, current, {"interfaces": body["interfaces"]}, True, stamp)
                except hosts._Refused as exc:  # noqa: SLF001 - the host route's refusal, answered as is
                    refused = _Refused(422, ERROR)
                    refused.response = exc.response
                    raise refused from None
            return _host(conn, hid)

    return _run(write)


def _storage(conn, hid: int, volumes: object, stamp: dict) -> None:
    if not isinstance(volumes, list):
        raise _Refused(422, ERROR, issues=[_issue("$.storage", "structure", "a list")])
    rows = []
    for i, vol in enumerate(volumes):
        values, client = _part(f"$.storage[{i}]", vol, snapshot_io.STORAGE_COLS, STORAGE_INTS)
        row, sources = _merge(None, values, client, stamp, snapshot_io.STORAGE_COLS)
        rows.append((row, sources))
    conn.execute("DELETE FROM storage_volume WHERE host_id = %s", (hid,))
    for i, (row, sources) in enumerate(rows):
        conn.execute(
            "INSERT INTO storage_volume (host_id, ord, mount, fs, size_bytes, export_rule, purpose, sources)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (hid, i, *(row[c] for c in snapshot_io.STORAGE_COLS), Jsonb(sources)),
        )


def _disks(conn, hid: int, disks: object, stamp: dict) -> None:
    """P2-D8: the host's physical disks, a full-list replace (like storage). kind one of DISK_KINDS,
    size_bytes a positive integer, rotational a boolean (each may be null, but not all of them: R6); a device
    name at most once."""
    if not isinstance(disks, list):
        raise _Refused(422, ERROR, issues=[_issue("$.disks", "structure", "a list")])
    rows, names = [], set()
    for i, disk in enumerate(disks):
        path = f"$.disks[{i}]"
        values, client = _part(path, disk, snapshot_io.DISK_COLS, DISK_INTS, DISK_BOOLS)
        if all(value is None for value in values.values()):  # R6: a row without any fact closes no gap
            raise _Refused(422, ERROR, issues=[_issue(path, "structure", "a disk with at least one value")])
        kind = values.get("kind")
        if kind is not None and kind not in snapshot.DISK_KINDS:
            raise _Refused(
                422, ERROR, issues=[_issue(f"{path}.kind", "enum", ", ".join(snapshot.DISK_KINDS))]
            )
        name = values.get("name")
        if name is not None:
            if name in names:
                raise _Refused(422, ERROR, issues=[_issue(f"{path}.name", "structure", "a device name once")])
            names.add(name)
        rows.append(_merge(None, values, client, stamp, snapshot_io.DISK_COLS))
    conn.execute("DELETE FROM disk WHERE host_id = %s", (hid,))
    for i, (row, sources) in enumerate(rows):
        conn.execute(
            "INSERT INTO disk (host_id, ord, name, model, size_bytes, kind, transport, rotational, sources)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (hid, i, *(row[c] for c in snapshot_io.DISK_COLS), Jsonb(sources)),
        )
