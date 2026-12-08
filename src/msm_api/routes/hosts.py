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
  is_container_host, notes_link, attributes.<k>; interface: ifname, ip, mac, kind, attributes.<k>) that is
  new or changed gets the client's `sources` entry, else
  {kind: "api", ref: "api:<METHOD> <route>:<request-id>", at: now}. An unchanged value keeps its source;
  a removed value loses it.
- PUT replaces every writable field; PATCH merges the given top-level fields onto the current host.
"""

from __future__ import annotations

import datetime as dt
import hashlib

import psycopg
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb
from pydantic import ValidationError

from msm_api import snapshot_io
from msm_api.models import WRITABLE, HostCreate, HostWrite, lock_key_paths
from msm_inventory import snapshot
from msm_inventory.parsers.lock_audit import canonical

router = APIRouter(tags=["hosts"])

HOST_FACTS = ("device_hostname", "role", "purpose_restriction", "status", "is_container_host", "notes_link")
NIC_FACTS = ("ifname", "ip", "mac", "kind")
PER_GROUP = ("ssh_config", "server_groups")


class _Refused(Exception):
    def __init__(self, status: int, error: str, **extra) -> None:
        super().__init__(error)
        self.response = JSONResponse({"error": error, **extra}, status_code=status)


# ------------------------------------------------------------------------------------------- read


def _hosts(conn) -> dict[str, dict]:
    return {h["name"]: h for h in snapshot_io.export(conn)["hosts"]}


def _resolve(conn, name: str) -> str | None:
    row = conn.execute(
        "SELECT name FROM host WHERE name = %s"
        " UNION ALL SELECT h.name FROM host_alias a JOIN host h ON h.id = a.host_id WHERE a.alias = %s",
        (name, name),
    ).fetchone()
    return row[0] if row else None


@router.get("/hosts", summary="List hosts (optional group / entity_type filter)")
def list_hosts(request: Request, group: str | None = None, entity_type: str | None = None) -> list[dict]:
    with request.app.state.db.connection() as conn:
        hosts = _hosts(conn)
    return [
        h
        for h in hosts.values()
        if (group is None or h["group"] == group) and (entity_type is None or h["entity_type"] == entity_type)
    ]


@router.get("/hosts/{name}", summary="One host by name or alias")
def get_host(request: Request, name: str):
    with request.app.state.db.connection() as conn:
        real = _resolve(conn, name)
        host = _hosts(conn).get(real) if real else None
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


def _parse(model, body: object):
    if not isinstance(body, dict):
        raise _Refused(
            422, "invalid-host", issues=[{"path": "$", "kind": "structure", "reason": "an object"}]
        )
    paths = lock_key_paths(body)
    if paths:
        raise _Refused(
            422, "lock-fields", paths=paths, detail="lock state changes only through /lock endpoints"
        )
    try:
        return model.model_validate(body).model_dump()
    except ValidationError as exc:
        raise _Refused(422, "invalid-host", issues=_model_issues(exc)) from None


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
        if k in client:
            out[k] = client[k]
        elif k in old_facts and old_facts[k] == v and k in old_src:
            out[k] = old_src[k]
        else:
            out[k] = stamp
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
    for table in ("host_alias", "network_interface", "access_method", "ssh_host_option"):
        conn.execute(f"DELETE FROM {table} WHERE host_id = %s", (hid,))  # noqa: S608 - fixed table names
    for i, alias in enumerate(data["aliases"]):
        conn.execute("INSERT INTO host_alias (host_id, alias, ord) VALUES (%s, %s, %s)", (hid, alias, i))
    old_nics = (old or {}).get("interfaces") or []
    for i, nic in enumerate(data["interfaces"]):
        prev = old_nics[i] if i < len(old_nics) else None
        src = _sources(nic, prev, nic["sources"], stamp, NIC_FACTS, f"$.interfaces[{i}]")
        conn.execute(
            "INSERT INTO network_interface"
            " (host_id, ifname, ip, mac, kind, is_primary, ord, attributes, sources)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (
                hid,
                nic["ifname"],
                nic["ip"],
                nic["mac"],
                nic["kind"],
                nic["is_primary"],
                nic["ord"] if nic["ord"] is not None else i,
                Jsonb(nic["attributes"]),
                Jsonb(src),
            ),
        )
    for i, acc in enumerate(data["access"]):
        conn.execute(
            "INSERT INTO access_method"
            " (host_id, protocol, port, credential_ref, sudo_secret_ref, password_login, ord)"
            " VALUES (%s, %s, %s, %s, %s, %s, %s)",
            (
                hid,
                acc["protocol"],
                acc["port"],
                acc["credential_ref"],
                acc["sudo_secret_ref"],
                acc["password_login"],
                i,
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


def _next_order(conn, artifact: str, gid: int) -> int:
    if artifact in PER_GROUP:
        sql = (
            "SELECT coalesce(max(e.sort_order), 0) + 10 FROM artifact_entry e JOIN host h ON h.id = e.host_id"
            " WHERE e.artifact = %s AND h.group_id = %s"
        )
        return conn.execute(sql, (artifact, gid)).fetchone()[0]
    sql = "SELECT coalesce(max(sort_order), 0) + 10 FROM artifact_entry WHERE artifact = %s"
    return conn.execute(sql, (artifact,)).fetchone()[0]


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
    except psycopg.errors.UniqueViolation:
        raise _Refused(409, "name-taken", detail="the name or an alias is taken") from None
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError) as exc:
        diag = exc.diag
        raise _Refused(
            422, "db-constraint", constraint=diag.constraint_name, message=diag.message_primary
        ) from None


@router.post("/hosts", status_code=201, summary="Create a host (LOCKED, e5 defaults)")
def create_host(request: Request, body: dict = Body(...)):  # noqa: B008
    try:
        data = _parse(HostCreate, body)
        name = data.pop("name")
        stamp = _stamp(request)

        def write():
            with request.app.state.db.connection() as conn:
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
                gid = values[1]
                arts = ["lock_registry", "server_groups"]
                if any(a["protocol"] == "ssh" for a in data["access"]):
                    arts.append("ssh_config")
                if any(a["sudo_secret_ref"] for a in data["access"]):
                    arts.append("ssh_sudo")
                for art in arts:
                    names = [name, *data["aliases"]] if art in ("ssh_config", "ssh_sudo") else []
                    conn.execute(
                        "INSERT INTO artifact_entry (artifact, host_id, sort_order, names)"
                        " VALUES (%s, %s, %s, %s)",
                        (art, hid, _next_order(conn, art, gid), names),
                    )
                _add_audit(conn, hid, name, data)
                return _hosts(conn)[name]

        return _db_errors(write)
    except _Refused as exc:
        return exc.response


def _update(request: Request, name: str, body: object, patch: bool):
    try:
        if not isinstance(body, dict):
            raise _Refused(
                422, "invalid-host", issues=[{"path": "$", "kind": "structure", "reason": "an object"}]
            )
        paths = lock_key_paths(body)
        if paths:
            raise _Refused(
                422, "lock-fields", paths=paths, detail="lock state changes only through /lock endpoints"
            )
        stamp = _stamp(request)

        def write():
            with request.app.state.db.connection() as conn:
                real = conn.execute("SELECT id FROM host WHERE name = %s FOR UPDATE", (name,)).fetchone()
                if real is None:
                    raise _Refused(404, "host-not-found")
                old = _hosts(conn)[name]
                merged = body
                if patch:
                    base = {k: old[k] for k in WRITABLE if k != "sources"}
                    base["interfaces"] = [
                        {k: v for k, v in n.items() if k != "sources"} for n in old["interfaces"]
                    ]
                    base["access"] = [
                        {k: v for k, v in a.items() if k != "attributes"} for a in old["access"]
                    ]
                    merged = base | body
                data = _parse(HostWrite, merged)
                _check(conn, name, data)
                conn.execute(
                    "UPDATE host SET entity_type = %s, group_id = %s, device_hostname = %s, role = %s,"
                    " purpose_restriction = %s, status = %s, is_container_host = %s, notes_link = %s,"
                    " attributes = %s, sources = %s WHERE id = %s",
                    (*_host_values(conn, data, old, stamp), real[0]),
                )
                _write_rows(conn, real[0], data, old, stamp)
                return _hosts(conn)[name]

        return _db_errors(write)
    except _Refused as exc:
        return exc.response


@router.put("/hosts/{name}", summary="Replace the writable fields of a host")
def put_host(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    return _update(request, name, body, patch=False)


@router.patch("/hosts/{name}", summary="Change some writable fields of a host")
def patch_host(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    return _update(request, name, body, patch=True)
