"""/v1/hosts (plan 1.6 Hosts, e5, a2, c2-e5): list, get by name or alias, create, PUT, PATCH.

- The wire form is the msm-snapshot/2 host as exported (snapshot_io.export).
- Writes: a `lock` key or `lock_seq` anywhere -> 422 lock-fields before anything else (a2). The body is
  checked by the pydantic model (unknown keys refused) and then by snapshot.validate on the assembled host
  (names, SSH options, secret NAMES, single-line text, secret_guard, known group and entity type) -> 422 with
  paths, never values. Name/alias taken -> 409 name-taken; another constraint -> 422 db-constraint.
- Create (e5): host_lock LOCKED + an `add` journal line (source api) through msm_lock_change; artifact entries
  lock_registry and server_groups always, ssh_config if an ssh access exists, ssh_sudo if an access has a
  sudo_secret_ref; sort_order = max + 10 within the group for the per-group artifacts (ssh_config,
  server_groups) and file-wide for ssh_sudo/lock_registry (the builder's order rule); comment_before [].
- Source stamping (c2-e5): a fact value (host: device_hostname, role, purpose_restriction, status,
  is_container_host, notes_link, attributes.<k>; interface: ifname, ip, mac, kind, dhcp, reservation,
  attributes.<k>) that is new or changed gets the client's `sources` entry, else
  {kind: "api", ref: "api:<METHOD> <route>:<request-id>", at: now}. A client entry equal to the stored source
  of a CHANGED value is stale and replaced by the api stamp (B7:h2). An unchanged value keeps its source;
  a removed value loses it. Interfaces are matched to the stored ones by identity (ifname, else ip, else
  mac), never by position.
- PUT replaces every writable field; PATCH merges the given top-level fields onto the current host. Stored
  interface dhcp/reservation and access attributes are part of the wire form and kept (B7:h1).
- Name and aliases change only through POST /v1/hosts/{name}/rename (T14B): PUT/PATCH with different aliases
  -> 422 use-rename; a PUT without `aliases` keeps them (B7-D1).
- Artifact entries follow the create rule on every update (B7-D1): lock_registry and server_groups always,
  ssh_config while an ssh access exists, ssh_sudo while an access has a sudo_secret_ref (added with names
  [name, *aliases] and the next sort_order, removed when the condition ends); a group change re-numbers the
  per-group entries (ssh_config, server_groups) to the new group's max + 10.
- Errors: a unique violation of the name/alias rules -> 409 name-taken; other database errors ->
  errors.db_error (stable body, never a value).
"""

from __future__ import annotations

import datetime as dt
import hashlib

import psycopg
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb
from pydantic import ValidationError

from msm_api import secret_guard, shape, snapshot_io
from msm_api.errors import db_error
from msm_api.models import WRITABLE, HostCreate, HostWrite, lock_key_paths
from msm_inventory import snapshot
from msm_inventory.parsers.lock_audit import canonical

router = APIRouter(tags=["hosts"])

from msm_inventory.sources import HOST_FACTS, NIC_FACTS  # noqa: E402 - one fact list (B12-F2 (4))

PER_GROUP = ("ssh_config", "server_groups")
NAME_CONSTRAINTS = ("host_name_key", "host_alias_alias_key")
NAME_MESSAGES = ("alias equals an existing host name", "host name equals an existing alias")
RENAME = "name and aliases change only through POST /v1/hosts/{name}/rename"
# PERF-3: far above what a host body uses (the exported host is 7 levels / ~430 items deep); checked before
# the lock-field paths and the secret scan walk the body; keys are field / attribute names
LIMITS = shape.Limits(depth=16, items=10_000, key=1024, string=65_536, chars=1 << 21)


class _Refused(Exception):
    def __init__(
        self, status: int = 0, error: str = "", *, response: JSONResponse | None = None, **extra
    ) -> None:
        super().__init__(error)
        self.response = response or JSONResponse({"error": error, **extra}, status_code=status)


def _too_deep() -> JSONResponse:
    issue = {"path": "$", "kind": "structure", "reason": "nested too deep"}
    return JSONResponse({"error": "invalid-host", "issues": [issue]}, status_code=422)


# ------------------------------------------------------------------------------------------- read


def _hosts(conn) -> dict[str, dict]:
    return {h["name"]: h for h in snapshot_io.export(conn)["hosts"]}


def _host(conn, name: str) -> dict | None:
    """One host as exported, built from its own rows (PERF-1, snapshot_io.export_host) - the answer of GET
    /v1/hosts/{name} and of every host write, without a whole-database export."""
    row = conn.execute("SELECT id FROM host WHERE name = %s", (name,)).fetchone()
    return snapshot_io.export_host(conn, row[0]) if row else None


def _resolve(conn, name: str) -> str | None:
    row = conn.execute(
        "SELECT name FROM host WHERE name = %s"
        " UNION ALL SELECT h.name FROM host_alias a JOIN host h ON h.id = a.host_id WHERE a.alias = %s",
        (name, name),
    ).fetchone()
    return row[0] if row else None


READ_TX = "SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ"  # B7:a10 - one consistent snapshot


@router.get("/hosts", summary="List hosts (optional group / entity_type filter)")
def list_hosts(request: Request, group: str | None = None, entity_type: str | None = None) -> list[dict]:
    with request.app.state.db.connection() as conn:
        conn.execute(READ_TX)
        hosts = _hosts(conn)
    return [
        h
        for h in hosts.values()
        if (group is None or h["group"] == group) and (entity_type is None or h["entity_type"] == entity_type)
    ]


@router.get("/hosts/{name}", summary="One host by name or alias")
def get_host(request: Request, name: str):
    with request.app.state.db.connection() as conn:
        conn.execute(READ_TX)
        real = _resolve(conn, name)
        host = _host(conn, real) if real else None
    if host is None:
        return JSONResponse({"error": "host-not-found"}, status_code=404)
    return host


# ------------------------------------------------------------------------------------------- checks


def _model_issues(exc: ValidationError) -> list[dict]:
    return [
        {
            "path": "$" + "".join(f"[{p}]" if isinstance(p, int) else f".{p}" for p in e["loc"]),
            "kind": "structure",
            "reason": e["msg"],
        }
        for e in exc.errors()
    ]


def _refuse_lock_fields(body: dict) -> None:
    """a2: a `lock` key or `lock_seq` anywhere -> 422 lock-fields. The answer lists key paths, so a body with
    a lock field is first scanned by secret_guard: a secret-shaped key is refused as a secret (path redacted)
    and never echoed (SEC-1 of the issue #14 audit). PERF-3: the cheap shape limits (LIMITS) come before
    both walks."""
    too_big = shape.refusal(body, LIMITS)
    if too_big:
        raise _Refused(422, "invalid-host", issues=[{"path": "$", "kind": "structure", "reason": too_big}])
    paths = lock_key_paths(body)
    if not paths:
        return
    try:
        secret_guard.check(body)
    except secret_guard.SecretRejected as exc:
        issue = {"path": exc.path, "kind": "secret", "reason": "secret-shaped value"}
        raise _Refused(422, "invalid-host", issues=[issue]) from None
    raise _Refused(422, "lock-fields", paths=paths, detail="lock state changes only through /lock endpoints")


def _parse(model, body: object):
    if not isinstance(body, dict):
        raise _Refused(
            422, "invalid-host", issues=[{"path": "$", "kind": "structure", "reason": "an object"}]
        )
    _refuse_lock_fields(body)
    try:
        return model.model_validate(body).model_dump()
    except ValidationError as exc:
        raise _Refused(422, "invalid-host", issues=_model_issues(exc)) from None


RESERVED = "a journal action, event kind or source word cannot name a host (B12:d2)"


def _reserved(conn, words) -> None:
    """B12:d2: the closed vocabularies of msm_reserved_word never name a host -> 409 reserved-name (as at
    delete); nothing is written."""
    if any(
        conn.execute("SELECT msm_reserved_word(%s)", (w,)).fetchone()[0] for w in words if isinstance(w, str)
    ):
        raise _Refused(409, "reserved-name", detail=RESERVED)


def _check(conn, name: str, data: dict) -> None:
    """snapshot.validate on the assembled host, with the database's groups and entity types."""
    groups = [{"name": r[0]} for r in conn.execute("SELECT name FROM host_group")]
    types = [{"name": r[0]} for r in conn.execute("SELECT name FROM entity_type WHERE applies_to = 'host'")]
    host = {"name": name, **data, "ssh_options": [list(o) for o in data["ssh_options"]]}
    doc = snapshot.normalize(
        {
            "settings": {"lock.default_state": "LOCKED"},
            "groups": groups,
            "entity_types": types,
            "hosts": [host],
        }
    )
    issues = [
        {"path": i.path.replace("$.hosts[0]", "$", 1), "kind": i.kind, "reason": i.reason}
        for i in snapshot.validate(doc)
        if i.path.startswith("$.hosts[0]")
    ]
    if data["entity_type"] not in {t["name"] for t in types}:
        issues.append({"path": "$.entity_type", "kind": "reference", "reason": "unknown entity type"})
    if issues:
        raise _Refused(422, "invalid-host", issues=issues)


# ------------------------------------------------------------------------------------------- sources


def _is_set(key: str, value: object) -> bool:
    return value is not None and not (key == "is_container_host" and value is False)


def _facts(row: dict, keys: tuple) -> dict:
    out = {k: row.get(k) for k in keys if _is_set(k, row.get(k))}
    out.update({f"attributes.{k}": v for k, v in (row.get("attributes") or {}).items()})
    return out


def _sources(new: dict, old: dict | None, client: dict, stamp: dict, keys: tuple, path: str) -> dict:
    facts, old_facts = _facts(new, keys), _facts(old or {}, keys)
    old_src = (old or {}).get("sources") or {}
    orphans = sorted(set(client) - set(facts))
    if orphans:
        raise _Refused(
            422,
            "invalid-host",
            issues=[
                {
                    "path": f"{path}.sources.{k}",
                    "kind": "reference",
                    "reason": "source for a value that is not set",
                }
                for k in orphans
            ],
        )
    out = {}
    for k, v in facts.items():
        unchanged = k in old_facts and old_facts[k] == v
        if k in client and (unchanged or client[k] != old_src.get(k)):
            out[k] = client[k]  # a new client source (or the kept one of an unchanged value)
        elif unchanged and k in old_src:
            out[k] = old_src[k]
        else:
            out[k] = stamp  # new/changed value without a fresh source (a re-sent old source is stale, B7:h2)
    return out


def _nic_key(nic: dict) -> tuple | None:
    for k in ("ifname", "ip", "mac"):
        if nic.get(k):
            return (k, nic[k])
    return None


def _match_old(new: list[dict], old: list[dict]) -> list[dict | None]:
    """B7:h2 - the stored interface each new one replaces, matched by identity (ifname, else ip, else mac)."""
    pool = list(old)
    out = []
    for nic in new:
        key = _nic_key(nic)
        prev = next((o for o in pool if key is not None and _nic_key(o) == key), None)
        if prev is not None:
            pool.remove(prev)
        out.append(prev)
    return out


def _stamp(request: Request) -> dict:
    route = getattr(request.scope.get("route"), "path", "")
    at = dt.datetime.now(dt.UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return {"kind": "api", "ref": f"api:{request.method} /v1{route}:{request.state.request_id}", "at": at}


# ------------------------------------------------------------------------------------------- write


def _group_id(conn, group: str) -> int:
    row = conn.execute("SELECT id FROM host_group WHERE name = %s", (group,)).fetchone()
    if row is None:
        raise _Refused(
            422, "invalid-host", issues=[{"path": "$.group", "kind": "reference", "reason": "unknown group"}]
        )
    return row[0]


def _write_rows(conn, hid: int, data: dict, old: dict | None, stamp: dict) -> None:
    tables = ("network_interface", "access_method", "ssh_host_option")
    if old is None:  # create; on update the aliases are unchanged (rename only, B7-D1)
        for i, alias in enumerate(data["aliases"]):
            conn.execute("INSERT INTO host_alias (host_id, alias, ord) VALUES (%s, %s, %s)", (hid, alias, i))
    for table in tables:
        conn.execute(f"DELETE FROM {table} WHERE host_id = %s", (hid,))  # noqa: S608 - fixed table names
    old_nics = _match_old(data["interfaces"], (old or {}).get("interfaces") or [])
    for i, (nic, prev) in enumerate(zip(data["interfaces"], old_nics, strict=True)):
        src = _sources(nic, prev, nic["sources"], stamp, NIC_FACTS, f"$.interfaces[{i}]")
        conn.execute(
            "INSERT INTO network_interface"
            " (host_id, ifname, ip, mac, kind, dhcp, reservation, is_primary, ord, attributes, sources)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                hid,
                nic["ifname"],
                nic["ip"],
                nic["mac"],
                nic["kind"],
                nic["dhcp"],
                nic["reservation"],
                nic["is_primary"],
                nic["ord"] if nic["ord"] is not None else i,
                Jsonb(nic["attributes"]),
                Jsonb(src),
            ),
        )
    for i, acc in enumerate(data["access"]):
        conn.execute(
            "INSERT INTO access_method"
            " (host_id, protocol, port, credential_ref, sudo_secret_ref, password_login, ord, attributes)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                hid,
                acc["protocol"],
                acc["port"],
                acc["credential_ref"],
                acc["sudo_secret_ref"],
                acc["password_login"],
                i,
                Jsonb(acc["attributes"]),
            ),
        )
    for i, (kw, val) in enumerate(data["ssh_options"]):
        conn.execute(
            "INSERT INTO ssh_host_option (host_id, ord, keyword, value) VALUES (%s, %s, %s, %s)",
            (hid, i, kw, val),
        )


def _host_values(conn, data: dict, old: dict | None, stamp: dict) -> tuple:
    src = _sources(data, old, data["sources"], stamp, HOST_FACTS, "$")
    return (
        data["entity_type"],
        _group_id(conn, data["group"]),
        *(data[k] for k in HOST_FACTS),
        Jsonb(data["attributes"]),
        Jsonb(src),
    )


def _next_order(conn, artifact: str, gid: int, hid: int) -> int:
    """Max + 10 over the OTHER hosts' entries: within the group for PER_GROUP artifacts, else file-wide."""
    if artifact in PER_GROUP:
        sql = (
            "SELECT coalesce(max(e.sort_order), 0) + 10 FROM artifact_entry e JOIN host h ON h.id = e.host_id"
            " WHERE e.artifact = %s AND h.group_id = %s AND e.host_id <> %s"
        )
        return conn.execute(sql, (artifact, gid, hid)).fetchone()[0]
    sql = "SELECT coalesce(max(sort_order), 0) + 10 FROM artifact_entry WHERE artifact = %s AND host_id <> %s"
    return conn.execute(sql, (artifact, hid)).fetchone()[0]


def _wanted(access: list[dict]) -> set[str]:
    want = {"lock_registry", "server_groups"}
    if any(a["protocol"] == "ssh" for a in access):
        want.add("ssh_config")
    if any(a["sudo_secret_ref"] for a in access):
        want.add("ssh_sudo")
    return want


def _sync_artifacts(conn, hid: int, name: str, data: dict, regroup: bool, old: dict | None = None) -> None:
    """The create rule on create AND update (e5, B7-D1); see the module docstring. On update it acts on the
    TRANSITION of the access list only (B8:h3n): an entry the old access did not imply is never removed, one
    the new access does not add is never created, so a stored non-conforming entry set survives an unrelated
    update."""
    want = _wanted(data["access"])
    was = _wanted(old["access"]) if old is not None else set()
    have = {r[0] for r in conn.execute("SELECT artifact FROM artifact_entry WHERE host_id = %s", (hid,))}
    gid = _group_id(conn, data["group"])
    for art in sorted((was - want) & have):
        conn.execute("DELETE FROM artifact_entry WHERE host_id = %s AND artifact = %s", (hid, art))
    for art in sorted((want - was) - have):
        names = [name, *data["aliases"]] if art in ("ssh_config", "ssh_sudo") else []
        conn.execute(
            "INSERT INTO artifact_entry (artifact, host_id, sort_order, names) VALUES (%s, %s, %s, %s)",
            (art, hid, _next_order(conn, art, gid, hid), names),
        )
    if regroup:
        for art in sorted(want & have & set(PER_GROUP)):
            conn.execute(
                "UPDATE artifact_entry SET sort_order = %s WHERE host_id = %s AND artifact = %s",
                (_next_order(conn, art, gid, hid), hid, art),
            )


def _add_audit(conn, hid: int, name: str, data: dict) -> None:
    ts = dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    ip = next((n["ip"] for n in data["interfaces"] if n["is_primary"] and n["ip"]), None)
    line = {
        "ts": ts,
        "action": "add",
        "host": name,
        "by": "api",
        "aliases": data["aliases"],
        "group": data["group"],
    }
    if ip is not None:
        line["ip"] = ip
    line["state"] = "LOCKED"
    digest = hashlib.sha256(canonical(line).encode("utf-8")).hexdigest()
    n = conn.execute(
        "SELECT count(*) FROM lock_audit WHERE natural_key LIKE %s", (digest + ":%",)
    ).fetchone()[0]
    audit = {
        "ts_text": ts,
        "action": "add",
        "host_text": name,
        "by_user": "api",
        "details": {k: v for k, v in line.items() if k not in ("ts", "action", "host", "by")},
        "key_order": list(line),
        "source": "api",
        "natural_key": f"{digest}:{n + 1}",
    }
    conn.execute("SELECT * FROM msm_lock_change(%s, 'LOCKED', NULL, NULL, NULL, %s)", (hid, Jsonb(audit)))


def _db_errors(fn):
    try:
        return fn()
    except psycopg.errors.UniqueViolation as exc:
        diag = exc.diag
        if diag.constraint_name in NAME_CONSTRAINTS or diag.message_primary in NAME_MESSAGES:
            raise _Refused(409, "name-taken", detail="the name or an alias is taken") from None
        raise _Refused(response=db_error(exc)) from None
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException) as exc:
        raise _Refused(response=db_error(exc)) from None


@router.post("/hosts", status_code=201, summary="Create a host (LOCKED, e5 defaults)")
def create_host(request: Request, body: dict = Body(...)):  # noqa: B008
    try:
        data = _parse(HostCreate, body)
        name = data.pop("name")
        stamp = _stamp(request)

        def write():
            with request.app.state.db.connection() as conn:
                _reserved(conn, [name, *(data.get("aliases") or [])])
                _check(conn, name, data)
                values = _host_values(conn, data, None, stamp)
                hid = conn.execute(
                    "INSERT INTO host (name, entity_type, group_id, device_hostname, role,"
                    " purpose_restriction,"
                    " status, is_container_host, notes_link, attributes, sources)"
                    " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                    (name, *values),
                ).fetchone()[0]
                _write_rows(conn, hid, data, None, stamp)
                _sync_artifacts(conn, hid, name, data, regroup=False)
                _add_audit(conn, hid, name, data)
                return snapshot_io.export_host(conn, hid)

        return _db_errors(write)
    except _Refused as exc:
        return exc.response
    except RecursionError:  # B7:a7 - nesting deeper than the checks can walk
        return _too_deep()


def update_in(conn, name: str, body: object, patch: bool, stamp: dict) -> dict:
    """PUT/PATCH of host NAME inside the caller's transaction (also used by PUT .../facts, B16:s1). Raises
    _Refused; returns the host as exported."""
    if not isinstance(body, dict):
        raise _Refused(
            422, "invalid-host", issues=[{"path": "$", "kind": "structure", "reason": "an object"}]
        )
    _refuse_lock_fields(body)
    real = conn.execute("SELECT id FROM host WHERE name = %s FOR UPDATE", (name,)).fetchone()
    if real is None:
        raise _Refused(404, "host-not-found")
    old = snapshot_io.export_host(conn, real[0])
    if "aliases" in body and body["aliases"] != old["aliases"]:
        raise _Refused(422, "use-rename", detail=RENAME)
    merged = {**body, "aliases": old["aliases"]}
    if patch:
        base = {k: old[k] for k in WRITABLE if k != "sources"}
        base["interfaces"] = [{k: v for k, v in n.items() if k != "sources"} for n in old["interfaces"]]
        merged = base | merged
    data = _parse(HostWrite, merged)
    _check(conn, name, data)
    conn.execute(
        "UPDATE host SET entity_type = %s, group_id = %s, device_hostname = %s, role = %s,"
        " purpose_restriction = %s, status = %s, is_container_host = %s, notes_link = %s,"
        " attributes = %s, sources = %s WHERE id = %s",
        (*_host_values(conn, data, old, stamp), real[0]),
    )
    _write_rows(conn, real[0], data, old, stamp)
    _sync_artifacts(conn, real[0], name, data, regroup=data["group"] != old["group"], old=old)
    return snapshot_io.export_host(conn, real[0])


def _update(request: Request, name: str, body: object, patch: bool):
    try:
        stamp = _stamp(request)

        def write():
            with request.app.state.db.connection() as conn:
                return update_in(conn, name, body, patch, stamp)

        return _db_errors(write)
    except _Refused as exc:
        return exc.response
    except RecursionError:  # B7:a7 - nesting deeper than the checks can walk
        return _too_deep()


@router.put("/hosts/{name}", summary="Replace the writable fields of a host")
def put_host(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    return _update(request, name, body, patch=False)


@router.patch("/hosts/{name}", summary="Change some writable fields of a host")
def patch_host(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    return _update(request, name, body, patch=True)
