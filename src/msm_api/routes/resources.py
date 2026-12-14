"""/v1 other resources (plan 1.6 Other resources, a1, a2, c2-e5, c3-a1): groups, services, entity types, doc
links, events, lock exceptions, settings, artifact texts and POST /v1/migration/unswitch.

- Wire forms: groups, services, entity types, exceptions and artifact texts as in msm-snapshot/2 (the export
  readers of snapshot_io + snapshot.normalize); doc links {id, host, group, kind, target, title}; events
  {id, host, at_text, kind, action, detail, task, source, ord}. A host reference in a body may be a name or an
  alias; responses carry the host NAME.
- Writes: unknown keys refused; values checked by snapshot.validate (the import rules: names, single-line
  text, comment lines, markdown cells, registry values, secret_guard) or validate.py before the database is
  touched -> 422 {error, issues: [{path, kind, reason}]} (never a value). Unknown resource -> 404
  {"error": "<resource>-not-found"}; existing name on create -> 409 "<resource>-exists"; delete of a group or
  entity type still in use -> 409 "<resource>-in-use". Other database errors -> errors.db_error.
- Services: fact values (namespace, argo_app, endpoint_url, lb_ip, port, protocol, repo_url, status,
  attributes.<k>) that are new or changed get the client's `sources` entry, else the api stamp (c2-e5; a
  re-sent stored source of a changed value is stale and replaced). `kind` must be a service entity type.
- Events: POST/GET/DELETE; kinds `migration` (written by the database functions), `llm-history` (part of
  an LLM record, T17), `llm-authorization` (T17), `rename` (B8) and `host:text` (#14) are reserved: POST ->
  422 reserved-kind, DELETE -> 409 reserved-kind. A POSTed kind is a-z, 0-9, '-', '_' (CLIENT_EVENT_KIND_RE,
  SEC-2), else 422 invalid-kind; stored kinds outside it stay readable.
- Exceptions: create / update `fields` (+ field_order = a permutation of the field keys, default: body order;
  sort_order default max + 10); lanes are recomputed by msm_inventory.lanes over every host's tokens and
  stored in lock_exception_lane in the same transaction. B9-D1 (the owner's server-lock journal): create,
  update and DELETE (revoke) need a non-blank `authorization` (optional `by`, default "api") and write ONE
  lock_audit row in the same transaction - action exception-add / exception-update / exception-remove,
  exception_id, host_id NULL, source api; line {ts, action, exception_id, by, authorization[, fields]}. The
  answer carries `journal` {line, natural_key} so lockops can append the line locally; an identical PUT
  changes nothing and writes no row (journal null).
- Settings: `lock.*` and every `migration.*` key except `migration.switched` are read-only (422
  read-only-setting, a2). `migration.switched` only false -> true here (a boolean; true -> false -> 422
  use-unswitch). Other keys: any JSON value (secret_guard applies).
- Artifact texts: the fixed slots only (snapshot.TEXT_SLOTS; anything else, e.g. the SSH guard, -> 422
  unknown-slot on PUT, 404 on GET); body grammar by validate.check_artifact_text (comment lines; for
  ssh_config.defaults exactly one `Host *` block with allowlisted options).
- POST /v1/migration/unswitch {authorization} (rw; c3-a1, B7-N1): blank -> 422; calls msm_unswitch()
  (SECURITY DEFINER): switched true -> false + event row (kind migration, action unswitch, host_id NULL,
  detail {authorization: verbatim}) -> {"switched": false, "changed": true}; already false -> 200 no-op
  {"switched": false, "changed": false}.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import logging
import re
from typing import Any

import psycopg
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse, Response
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, ValidationError

from msm_api import mentions, snapshot_io
from msm_api.errors import db_error
from msm_api.models import Source
from msm_api.routes.lock import has_text, journal, loc_path
from msm_inventory import lanes, secret_guard, snapshot
from msm_inventory import validate as v

router = APIRouter(tags=["resources"])
log = logging.getLogger("msm.resources")

from msm_inventory.sources import SERVICE_FACTS  # noqa: E402 - one fact list (B12-F2 (4))

# B8: written by endpoints; host:text = the journal of PATCH .../vault-row and PUT .../artifacts/{a} (#14)
RESERVED_EVENT_KINDS = ("migration", "llm-history", "llm-authorization", "rename", "host:text")
# SEC-2 / I14:r9: the kinds a client may POST - an allow-list (ASCII lower-case letters, digits, '-', '_';
# first a letter or digit; at most 64), so no look-alike of a reserved kind (other scripts, invisible
# characters, colon / hyphen look-alikes, upper case) can be posted. Stored kinds outside it (an import,
# older data) stay readable; only POST /v1/events applies it.
CLIENT_EVENT_KIND_RE = re.compile(r"[a-z0-9][a-z0-9_-]{0,63}")


def check_client_event_kind(kind: str) -> str | None:
    """The refusal for a client-posted event kind, or None: 'reserved-kind' for an exact reserved kind
    (written by the database / LLM / host-text endpoints only), 'invalid-kind' for any kind outside the
    allow-list."""
    if kind in RESERVED_EVENT_KINDS:
        return "reserved-kind"
    return None if CLIENT_EVENT_KIND_RE.fullmatch(kind) else "invalid-kind"


SETTING_KEY_RE = re.compile(r"[a-z][a-z0-9_]*(\.[a-z][a-z0-9_]*)+")
READERS = {
    "groups": snapshot_io._groups,  # noqa: SLF001 - the export readers ARE the wire form
    "services": snapshot_io._services,  # noqa: SLF001
    "entity_types": snapshot_io._entity_types,  # noqa: SLF001
    "lock_exceptions": snapshot_io._lock_exceptions,  # noqa: SLF001
    "artifact_texts": snapshot_io._artifact_texts,  # noqa: SLF001
}


class _Refused(Exception):
    def __init__(self, status: int, error: str, **extra) -> None:
        super().__init__(error)
        self.response = JSONResponse({"error": error, **extra}, status_code=status)


class _Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


class Vault(_Strict):
    heading: str | None = None
    intro: list[str] = Field(default_factory=list)
    columns: list[str] = Field(default_factory=list)


class GroupWrite(_Strict):
    sort_order: int | None = None
    description: str | None = None
    usage_rule: str | None = None
    hard_restriction: str | None = None
    ssh_comment: list[str] = Field(default_factory=list)
    ssh_blank_after_comment: bool = True
    vault: Vault | None = None
    attributes: dict = Field(default_factory=dict)


class GroupCreate(GroupWrite):
    name: str


class EntityTypeWrite(_Strict):
    applies_to: str
    description: str | None = None
    required_facts: list[str] = Field(default_factory=list)
    attributes: dict = Field(default_factory=dict)


class EntityTypeCreate(EntityTypeWrite):
    name: str


class ServiceWrite(_Strict):
    kind: str
    host: str | None = None
    namespace: str | None = None
    argo_app: str | None = None
    endpoint_url: str | None = None
    lb_ip: str | None = None
    port: int | None = Field(default=None, ge=1, le=65535)
    protocol: str | None = None
    repo_url: str | None = None
    status: str | None = None
    attributes: dict = Field(default_factory=dict)
    sources: dict[str, Source] = Field(default_factory=dict)


class ServiceCreate(ServiceWrite):
    name: str


class DocLinkWrite(_Strict):
    host: str | None = None
    group: str | None = None
    kind: str
    target: str
    title: str | None = None


class EventCreate(_Strict):
    host: str | None = None
    kind: str
    action: str | None = None
    at_text: str | None = None
    task: str | None = None
    source: str | None = None
    detail: dict = Field(default_factory=dict)
    ord: int = 0


class ExceptionWrite(_Strict):
    fields: dict
    field_order: list[str] | None = None
    sort_order: int | None = None
    authorization: str | None = None
    by: str | None = None


class ExceptionCreate(ExceptionWrite):
    id: str


class ExceptionDelete(_Strict):
    authorization: str | None = None
    by: str | None = None


class ArtifactTextWrite(_Strict):
    body: str


class SettingWrite(_Strict):
    value: Any


class Unswitch(_Strict):
    authorization: str


# ------------------------------------------------------------------------------------------- helpers


def _issue(path: str, kind: str, reason: str) -> dict:
    return {"path": path, "kind": kind, "reason": reason}


def _parse(model, body: object, error: str) -> dict:
    if not isinstance(body, dict):
        raise _Refused(422, error, issues=[_issue("$", "structure", "an object")])
    try:
        return model.model_validate(body).model_dump()
    except ValidationError as exc:
        issues = [_issue(loc_path(e), "structure", e["msg"]) for e in exc.errors()]
        raise _Refused(422, error, issues=issues) from None


def _validated(key: str, item: dict, error: str) -> None:
    """snapshot.validate on a document holding only ITEM in list KEY; issues of ITEM -> 422 ERROR."""
    doc = snapshot.normalize({"settings": {"lock.default_state": "LOCKED"}, key: [item]})
    prefix = f"$.{key}[0]"
    issues = [
        _issue(i.path.replace(prefix, "$", 1), i.kind, i.reason)
        for i in snapshot.validate(doc)
        if i.path.startswith(prefix)
    ]
    if issues:
        raise _Refused(422, error, issues=issues)


def _secrets(value: object, error: str, path: str = "$") -> None:
    try:
        secret_guard.check(value, path)
    except secret_guard.SecretRejected as exc:
        raise _Refused(422, error, issues=[_issue(exc.path, "secret", "secret-shaped value")]) from None


def _texts(data: dict, keys: tuple, error: str) -> None:
    issues = []
    for k in keys:
        if data.get(k) is not None:
            try:
                v.check_text(data[k])
            except v.ValidationError as exc:
                issues.append(_issue(f"$.{k}", exc.kind, exc.reason))
    if issues:
        raise _Refused(422, error, issues=issues)


def _one(conn, key: str, ident: str, field: str = "name") -> dict | None:
    items = snapshot.normalize({key: READERS[key](conn)})[key]
    return next((x for x in items if x[field] == ident), None)


def _all(conn, key: str) -> list[dict]:
    return snapshot.normalize({key: READERS[key](conn)})[key]


def _host_ref(conn, name: str | None, error: str, path: str = "$.host") -> int | None:
    if name is None:
        return None
    host = mentions.resolve(conn, name)
    if host is None:
        raise _Refused(422, error, issues=[_issue(path, "reference", "unknown host")])
    return host[0]


def _stamp(request: Request) -> dict:
    route = getattr(request.scope.get("route"), "path", "")
    at = dt.datetime.now(dt.UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
    return {"kind": "api", "ref": f"api:{request.method} /v1{route}:{request.state.request_id}", "at": at}


def _next_order(conn, table: str) -> int:
    queries = {  # fixed statements, no identifier from input
        "host_group": "SELECT coalesce(max(sort_order), 0) + 10 FROM host_group",
        "lock_exception": "SELECT coalesce(max(sort_order), 0) + 10 FROM lock_exception",
    }
    return conn.execute(queries[table]).fetchone()[0]


def _run(fn):
    """Run FN; _Refused -> its answer, database errors -> errors.db_error, too deep -> 422."""
    try:
        return fn()
    except _Refused as exc:
        return exc.response
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException) as exc:
        return db_error(exc)
    except RecursionError:
        return JSONResponse(
            {"error": "invalid-request", "issues": [_issue("$", "structure", "nested too deep")]}, 422
        )


def _db(request: Request):
    return request.app.state.db.connection()


READ_TX = "SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ"


def _deleted() -> Response:
    return Response(status_code=204)


# ------------------------------------------------------------------------------------------- groups


# I14 cycle 6: the reason when a changed intro keeps a stored line outside the allow-list
_INTRO_REASON = (
    "the intro lines render as one paragraph: a changed intro must hold plain text and links written exactly"
    " as [text](https://...), [text](http://...) or [text](mailto:...) in every line; a stored line outside"
    " that form can only be sent back in an unchanged intro"
)


def _group_vault_text(data: dict, stored: dict | None = None) -> None:
    """SEC-4 / I14 cycle 6: the vault heading / intro / columns of a group written through the API render into
    the owner's Server-Groups.md - plain text and links written exactly as [text](http(s)://...) or
    [text](mailto:...) (validate.refuse_active_markdown, an allow-list). Runs after snapshot.validate (types
    and line rules hold). Imports keep snapshot.validate's rule, so a live group may hold text outside the
    allow-list: with STORED (the group's current vault, PUT) a heading, intro line or column equal to the
    stored one at the same position is taken unchanged and only new or changed lines are judged. The intro
    lines render as one paragraph, so a changed intro is also judged joined with '\\n' (issue path
    '$.vault.intro'): it passes only when every line is in the allowed form, and an unchanged intro is taken
    as it is. The value is never echoed."""
    vault = data.get("vault") or {}
    old = stored or {}
    kept = stored is not None

    def same(field: str, i: int, value: str) -> bool:
        lines = old.get(field) or []
        return kept and i < len(lines) and lines[i] == value

    values = []
    heading = vault.get("heading")
    if heading is not None and not (kept and heading == old.get("heading")):
        values.append(("$.vault.heading", "text", heading))
    intro = list(vault.get("intro") or [])
    values += [(f"$.vault.intro[{i}]", "text", s) for i, s in enumerate(intro) if not same("intro", i, s)]
    values += [
        (f"$.vault.columns[{i}]", "markdown_cell", s)
        for i, s in enumerate(vault.get("columns") or [])
        if not same("columns", i, s)
    ]
    issues = []
    for path, kind, value in values:
        try:
            v.refuse_active_markdown(kind, value)
        except v.ValidationError as exc:
            issues.append(_issue(path, exc.kind, exc.reason))
    changed = not kept or intro != list(old.get("intro") or [])
    if changed and not any(i["path"].startswith("$.vault.intro[") for i in issues):
        try:
            v.refuse_active_markdown("text", "\n".join(intro))
        except v.ValidationError as exc:
            issues.append(_issue("$.vault.intro", exc.kind, _INTRO_REASON if kept else exc.reason))
    if issues:
        raise _Refused(422, "invalid-group", issues=issues)


def _group_row(data: dict) -> tuple:
    vault = data["vault"] or {}
    return (
        data["description"],
        data["usage_rule"],
        data["hard_restriction"],
        data["ssh_comment"],
        data["ssh_blank_after_comment"],
        vault.get("heading"),
        vault.get("intro", []),
        vault.get("columns", []),
        Jsonb(data["attributes"]),
    )


@router.get("/groups", summary="List host groups")
def list_groups(request: Request) -> list[dict]:
    with _db(request) as conn:
        conn.execute(READ_TX)
        return _all(conn, "groups")


@router.get("/groups/{name}", summary="One host group")
def get_group(request: Request, name: str):
    with _db(request) as conn:
        conn.execute(READ_TX)
        group = _one(conn, "groups", name)
    return group or JSONResponse({"error": "group-not-found"}, status_code=404)


@router.post("/groups", status_code=201, summary="Create a host group")
def create_group(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(GroupCreate, body, "invalid-group")
        _validated("groups", data, "invalid-group")
        _group_vault_text(data)
        with _db(request) as conn:
            if conn.execute("SELECT 1 FROM host_group WHERE name = %s", (data["name"],)).fetchone():
                raise _Refused(409, "group-exists")
            order = data["sort_order"] if data["sort_order"] is not None else _next_order(conn, "host_group")
            conn.execute(
                "INSERT INTO host_group (name, sort_order, description, usage_rule, hard_restriction,"
                " ssh_comment, ssh_blank_after_comment, vault_heading, vault_intro, vault_columns,"
                " attributes)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (data["name"], order, *_group_row(data)),
            )
            return _one(conn, "groups", data["name"])

    return _run(write)


@router.put("/groups/{name}", summary="Replace the writable fields of a host group")
def put_group(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(GroupWrite, body, "invalid-group")
        _validated("groups", {"name": name, **data}, "invalid-group")
        with _db(request) as conn:
            row = conn.execute(
                "SELECT sort_order, vault_heading, vault_intro, vault_columns FROM host_group"
                " WHERE name = %s FOR UPDATE",
                (name,),
            ).fetchone()
            if row is None:
                raise _Refused(404, "group-not-found")
            # I14 cycle 6: vault text equal to the stored text is taken unchanged
            _group_vault_text(data, {"heading": row[1], "intro": row[2] or [], "columns": row[3] or []})
            order = data["sort_order"] if data["sort_order"] is not None else row[0]
            conn.execute(
                "UPDATE host_group SET sort_order = %s, description = %s, usage_rule = %s,"
                " hard_restriction = %s, ssh_comment = %s, ssh_blank_after_comment = %s, vault_heading = %s,"
                " vault_intro = %s,"
                " vault_columns = %s, attributes = %s WHERE name = %s",
                (order, *_group_row(data), name),
            )
            return _one(conn, "groups", name)

    return _run(write)


@router.delete("/groups/{name}", status_code=204, summary="Delete an empty host group")
def delete_group(request: Request, name: str):
    def write():
        with _db(request) as conn:
            row = conn.execute("SELECT id FROM host_group WHERE name = %s FOR UPDATE", (name,)).fetchone()
            if row is None:
                raise _Refused(404, "group-not-found")
            if conn.execute("SELECT 1 FROM host WHERE group_id = %s LIMIT 1", (row[0],)).fetchone():
                raise _Refused(409, "group-in-use", detail="move or delete its hosts first")
            conn.execute("DELETE FROM host_group WHERE id = %s", (row[0],))
        return _deleted()

    return _run(write)


# ------------------------------------------------------------------------------------------- entity types


def _check_entity_type(data: dict) -> None:
    _validated("entity_types", data, "invalid-entity-type")
    if data["applies_to"] not in ("host", "service"):
        raise _Refused(
            422,
            "invalid-entity-type",
            issues=[_issue("$.applies_to", "enum", "must be one of host, service")],
        )


def _entity_type_used(conn, name: str) -> bool:
    return bool(
        conn.execute(
            "SELECT EXISTS (SELECT 1 FROM host WHERE entity_type = %s)"
            " OR EXISTS (SELECT 1 FROM service WHERE kind = %s)",
            (name, name),
        ).fetchone()[0]
    )


@router.get("/entity-types", summary="List entity types")
def list_entity_types(request: Request) -> list[dict]:
    with _db(request) as conn:
        conn.execute(READ_TX)
        return _all(conn, "entity_types")


@router.get("/entity-types/{name}", summary="One entity type")
def get_entity_type(request: Request, name: str):
    with _db(request) as conn:
        conn.execute(READ_TX)
        et = _one(conn, "entity_types", name)
    return et or JSONResponse({"error": "entity-type-not-found"}, status_code=404)


@router.post("/entity-types", status_code=201, summary="Create an entity type")
def create_entity_type(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(EntityTypeCreate, body, "invalid-entity-type")
        _check_entity_type(data)
        with _db(request) as conn:
            if conn.execute("SELECT 1 FROM entity_type WHERE name = %s", (data["name"],)).fetchone():
                raise _Refused(409, "entity-type-exists")
            conn.execute(
                "INSERT INTO entity_type (name, applies_to, description, required_facts, attributes)"
                " VALUES (%s, %s, %s, %s, %s)",
                (
                    data["name"],
                    data["applies_to"],
                    data["description"],
                    data["required_facts"],
                    Jsonb(data["attributes"]),
                ),
            )
            return _one(conn, "entity_types", data["name"])

    return _run(write)


@router.put("/entity-types/{name}", summary="Replace the writable fields of an entity type")
def put_entity_type(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(EntityTypeWrite, body, "invalid-entity-type")
        _check_entity_type({"name": name, **data})
        with _db(request) as conn:
            row = conn.execute(
                "SELECT applies_to FROM entity_type WHERE name = %s FOR UPDATE", (name,)
            ).fetchone()
            if row is None:
                raise _Refused(404, "entity-type-not-found")
            if row[0] != data["applies_to"] and _entity_type_used(conn, name):
                raise _Refused(409, "entity-type-in-use", detail="applies_to of a used entity type")
            conn.execute(
                "UPDATE entity_type SET applies_to = %s, description = %s, required_facts = %s,"
                " attributes = %s WHERE name = %s",
                (
                    data["applies_to"],
                    data["description"],
                    data["required_facts"],
                    Jsonb(data["attributes"]),
                    name,
                ),
            )
            return _one(conn, "entity_types", name)

    return _run(write)


@router.delete("/entity-types/{name}", status_code=204, summary="Delete an unused entity type")
def delete_entity_type(request: Request, name: str):
    def write():
        with _db(request) as conn:
            if not conn.execute("SELECT 1 FROM entity_type WHERE name = %s FOR UPDATE", (name,)).fetchone():
                raise _Refused(404, "entity-type-not-found")
            if _entity_type_used(conn, name):
                raise _Refused(409, "entity-type-in-use", detail="hosts or services use it")
            conn.execute("DELETE FROM entity_type WHERE name = %s", (name,))
        return _deleted()

    return _run(write)


# ------------------------------------------------------------------------------------------- services


def _service_facts(row: dict) -> dict:
    out = {k: row.get(k) for k in SERVICE_FACTS if row.get(k) is not None}
    out.update({f"attributes.{k}": x for k, x in (row.get("attributes") or {}).items()})
    return out


def _service_sources(new: dict, old: dict | None, stamp: dict) -> dict:
    """c2-e5 (as for hosts): a new/changed value gets the client's fresh source, else the api stamp."""
    client = new["sources"]
    facts, old_facts = _service_facts(new), _service_facts(old or {})
    old_src = (old or {}).get("sources") or {}
    orphans = sorted(set(client) - set(facts))
    if orphans:
        issues = [
            _issue(f"$.sources.{k}", "reference", "source for a value that is not set") for k in orphans
        ]
        raise _Refused(422, "invalid-service", issues=issues)
    out = {}
    for k, value in facts.items():
        unchanged = k in old_facts and old_facts[k] == value
        if k in client and (unchanged or client[k] != old_src.get(k)):
            out[k] = client[k]
        elif unchanged and k in old_src:
            out[k] = old_src[k]
        else:
            out[k] = stamp
    return out


def _check_service(conn, name: str, data: dict) -> int | None:
    item = {"name": name, **{k: x for k, x in data.items() if k != "host"}, "host": None}
    _validated("services", item, "invalid-service")
    if data["lb_ip"] is not None:
        try:
            ipaddress.ip_address(data["lb_ip"])
        except ValueError:
            raise _Refused(
                422, "invalid-service", issues=[_issue("$.lb_ip", "ip", "must be an IPv4/IPv6 address")]
            ) from None
    kind = conn.execute("SELECT applies_to FROM entity_type WHERE name = %s", (data["kind"],)).fetchone()
    if kind is None or kind[0] != "service":
        raise _Refused(422, "invalid-service", issues=[_issue("$.kind", "reference", "not a service type")])
    return _host_ref(conn, data["host"], "invalid-service")


def _service_values(data: dict, hid: int | None, sources: dict) -> tuple:
    return (data["kind"], hid, *(data[k] for k in SERVICE_FACTS), Jsonb(data["attributes"]), Jsonb(sources))


@router.get("/services", summary="List services")
def list_services(request: Request) -> list[dict]:
    with _db(request) as conn:
        conn.execute(READ_TX)
        return _all(conn, "services")


@router.get("/services/{name}", summary="One service")
def get_service(request: Request, name: str):
    with _db(request) as conn:
        conn.execute(READ_TX)
        svc = _one(conn, "services", name)
    return svc or JSONResponse({"error": "service-not-found"}, status_code=404)


@router.post("/services", status_code=201, summary="Create a service")
def create_service(request: Request, body: dict = Body(...)):  # noqa: B008
    stamp = _stamp(request)

    def write():
        data = _parse(ServiceCreate, body, "invalid-service")
        name = data.pop("name")
        with _db(request) as conn:
            hid = _check_service(conn, name, data)
            if conn.execute("SELECT 1 FROM service WHERE name = %s", (name,)).fetchone():
                raise _Refused(409, "service-exists")
            conn.execute(
                "INSERT INTO service (name, kind, host_id, namespace, argo_app, endpoint_url, lb_ip, port,"
                " protocol, repo_url, status, attributes, sources)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)",
                (name, *_service_values(data, hid, _service_sources(data, None, stamp))),
            )
            return _one(conn, "services", name)

    return _run(write)


@router.put("/services/{name}", summary="Replace the writable fields of a service")
def put_service(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    stamp = _stamp(request)

    def write():
        data = _parse(ServiceWrite, body, "invalid-service")
        with _db(request) as conn:
            if not conn.execute("SELECT 1 FROM service WHERE name = %s FOR UPDATE", (name,)).fetchone():
                raise _Refused(404, "service-not-found")
            hid = _check_service(conn, name, data)
            old = _one(conn, "services", name)
            conn.execute(
                "UPDATE service SET kind = %s, host_id = %s, namespace = %s, argo_app = %s,"
                " endpoint_url = %s, lb_ip = %s, port = %s, protocol = %s, repo_url = %s, status = %s,"
                " attributes = %s,"
                " sources = %s WHERE name = %s",
                (*_service_values(data, hid, _service_sources(data, old, stamp)), name),
            )
            return _one(conn, "services", name)

    return _run(write)


@router.delete("/services/{name}", status_code=204, summary="Delete a service")
def delete_service(request: Request, name: str):
    def write():
        with _db(request) as conn:
            if conn.execute("DELETE FROM service WHERE name = %s RETURNING id", (name,)).fetchone() is None:
                raise _Refused(404, "service-not-found")
        return _deleted()

    return _run(write)


# ------------------------------------------------------------------------------------------- doc links

LINK_SELECT = (
    'SELECT d.id, h.name AS host, g.name AS "group", d.kind, d.target, d.title FROM doc_link d'
    " LEFT JOIN host h ON h.id = d.host_id LEFT JOIN host_group g ON g.id = d.group_id"
)


def _rows(conn, query: str, params: tuple = ()) -> list[dict]:
    cur = conn.execute(query, params)
    names = [d.name for d in cur.description]
    return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def _link(conn, link_id: int) -> dict | None:
    rows = _rows(conn, LINK_SELECT + " WHERE d.id = %s", (link_id,))
    return rows[0] if rows else None


def _link_owner(conn, data: dict) -> tuple[int | None, int | None]:
    _texts(data, ("kind", "target", "title"), "invalid-doc-link")
    _secrets({k: data[k] for k in ("kind", "target", "title")}, "invalid-doc-link")
    if (data["host"] is None) == (data["group"] is None):
        raise _Refused(
            422, "invalid-doc-link", issues=[_issue("$", "reference", "exactly one of host, group")]
        )
    hid = _host_ref(conn, data["host"], "invalid-doc-link")
    gid = None
    if data["group"] is not None:
        row = conn.execute("SELECT id FROM host_group WHERE name = %s", (data["group"],)).fetchone()
        if row is None:
            raise _Refused(422, "invalid-doc-link", issues=[_issue("$.group", "reference", "unknown group")])
        gid = row[0]
    return hid, gid


@router.get("/doc-links", summary="List doc links (optional host / group filter)")
def list_doc_links(request: Request, host: str | None = None, group: str | None = None) -> list[dict]:
    with _db(request) as conn:
        conn.execute(READ_TX)
        name = None
        if host is not None:
            resolved = mentions.resolve(conn, host)
            if resolved is None:
                return []
            name = resolved[1]
        rows = _rows(conn, LINK_SELECT + " ORDER BY d.id")
    return [r for r in rows if (name is None or r["host"] == name) and (group is None or r["group"] == group)]


@router.get("/doc-links/{link_id}", summary="One doc link")
def get_doc_link(request: Request, link_id: int):
    with _db(request) as conn:
        conn.execute(READ_TX)
        link = _link(conn, link_id)
    return link or JSONResponse({"error": "doc-link-not-found"}, status_code=404)


@router.post("/doc-links", status_code=201, summary="Create a doc link of a host or a group")
def create_doc_link(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(DocLinkWrite, body, "invalid-doc-link")
        with _db(request) as conn:
            hid, gid = _link_owner(conn, data)
            new_id = conn.execute(
                "INSERT INTO doc_link (host_id, group_id, kind, target, title) VALUES (%s, %s, %s, %s, %s)"
                " RETURNING id",
                (hid, gid, data["kind"], data["target"], data["title"]),
            ).fetchone()[0]
            return _link(conn, new_id)

    return _run(write)


@router.put("/doc-links/{link_id}", summary="Replace a doc link")
def put_doc_link(request: Request, link_id: int, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(DocLinkWrite, body, "invalid-doc-link")
        with _db(request) as conn:
            if not conn.execute("SELECT 1 FROM doc_link WHERE id = %s FOR UPDATE", (link_id,)).fetchone():
                raise _Refused(404, "doc-link-not-found")
            hid, gid = _link_owner(conn, data)
            conn.execute(
                "UPDATE doc_link SET host_id = %s, group_id = %s, kind = %s, target = %s, title = %s"
                " WHERE id = %s",
                (hid, gid, data["kind"], data["target"], data["title"], link_id),
            )
            return _link(conn, link_id)

    return _run(write)


@router.delete("/doc-links/{link_id}", status_code=204, summary="Delete a doc link")
def delete_doc_link(request: Request, link_id: int):
    def write():
        with _db(request) as conn:
            if conn.execute("DELETE FROM doc_link WHERE id = %s RETURNING id", (link_id,)).fetchone() is None:
                raise _Refused(404, "doc-link-not-found")
        return _deleted()

    return _run(write)


# ------------------------------------------------------------------------------------------- events

EVENT_SELECT = (
    "SELECT e.id, h.name AS host, e.at_text, e.kind, e.action, e.detail, e.task, e.source, e.ord FROM event e"
    " LEFT JOIN host h ON h.id = e.host_id"
)


def _event(conn, event_id: int) -> dict | None:
    rows = _rows(conn, EVENT_SELECT + " WHERE e.id = %s", (event_id,))
    return rows[0] if rows else None


@router.get("/events", summary="List events (optional host / kind filter)")
def list_events(request: Request, host: str | None = None, kind: str | None = None) -> list[dict]:
    with _db(request) as conn:
        conn.execute(READ_TX)
        name = None
        if host is not None:
            resolved = mentions.resolve(conn, host)
            if resolved is None:
                return []
            name = resolved[1]
        rows = _rows(conn, EVENT_SELECT + " ORDER BY e.id")
    return [r for r in rows if (name is None or r["host"] == name) and (kind is None or r["kind"] == kind)]


@router.get("/events/{event_id}", summary="One event")
def get_event(request: Request, event_id: int):
    with _db(request) as conn:
        conn.execute(READ_TX)
        event = _event(conn, event_id)
    return event or JSONResponse({"error": "event-not-found"}, status_code=404)


@router.post("/events", status_code=201, summary="Record an event")
def create_event(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(EventCreate, body, "invalid-event")
        _texts(data, ("kind", "action", "at_text", "task", "source"), "invalid-event")
        refused = check_client_event_kind(data["kind"])
        if refused == "reserved-kind":
            raise _Refused(422, refused, detail="written by the database / LLM endpoints only")
        if refused:
            raise _Refused(
                422, refused, detail="a kind is a-z, 0-9, '-' and '_' (first a letter or digit, at most 64)"
            )
        _secrets(
            {k: data[k] for k in ("kind", "action", "at_text", "task", "source", "detail")}, "invalid-event"
        )
        with _db(request) as conn:
            hid = _host_ref(conn, data["host"], "invalid-event")
            new_id = conn.execute(
                "INSERT INTO event (host_id, at_text, kind, action, detail, task, source, ord)"
                " VALUES (%s, %s, %s, %s, %s, %s, %s, %s) RETURNING id",
                (
                    hid,
                    data["at_text"],
                    data["kind"],
                    data["action"],
                    Jsonb(data["detail"]),
                    data["task"],
                    data["source"],
                    data["ord"],
                ),
            ).fetchone()[0]
            return _event(conn, new_id)

    return _run(write)


@router.delete("/events/{event_id}", status_code=204, summary="Delete an event")
def delete_event(request: Request, event_id: int):
    def write():
        with _db(request) as conn:
            row = conn.execute("SELECT kind FROM event WHERE id = %s FOR UPDATE", (event_id,)).fetchone()
            if row is None:
                raise _Refused(404, "event-not-found")
            if row[0] in RESERVED_EVENT_KINDS:
                raise _Refused(409, "reserved-kind", detail="this event is part of the migration/LLM record")
            conn.execute("DELETE FROM event WHERE id = %s", (event_id,))
        return _deleted()

    return _run(write)


# ------------------------------------------------------------------------------------------- exceptions


def _check_exception(exc_id: str, data: dict) -> list[str]:
    order = data["field_order"] if data["field_order"] is not None else list(data["fields"])
    item = {"id": exc_id, "fields": data["fields"], "field_order": order, "sort_order": data["sort_order"]}
    _validated("lock_exceptions", {**item, "lanes": []}, "invalid-exception")
    if sorted(order) != sorted(data["fields"]) or len(set(order)) != len(order):
        raise _Refused(
            422,
            "invalid-exception",
            issues=[_issue("$.field_order", "structure", "must list every field key exactly once")],
        )
    return order


def _store_lanes(conn, exc_id: str, fields: dict, order: list[str]) -> None:
    """Lanes of the exception recomputed by msm_inventory.lanes (the single lane implementation)."""
    hosts = mentions.host_tokens(conn)
    ids = dict(conn.execute("SELECT name, id FROM host"))
    conn.execute("DELETE FROM lock_exception_lane WHERE exception_id = %s", (exc_id,))
    for lane in lanes.lanes({k: fields[k] for k in order}, hosts):
        conn.execute(
            "INSERT INTO lock_exception_lane (exception_id, lane, host_id, keys) VALUES (%s, %s, %s, %s)",
            (exc_id, lane["lane"], ids[lane["host"]], lane["keys"]),
        )


@router.get("/exceptions", summary="List standing lock exceptions (with lanes)")
def list_exceptions(request: Request) -> list[dict]:
    with _db(request) as conn:
        conn.execute(READ_TX)
        return _all(conn, "lock_exceptions")


@router.get("/exceptions/{exc_id}", summary="One lock exception")
def get_exception(request: Request, exc_id: str):
    with _db(request) as conn:
        conn.execute(READ_TX)
        exc = _one(conn, "lock_exceptions", exc_id, "id")
    return exc or JSONResponse({"error": "exception-not-found"}, status_code=404)


def _exc_authorization(data: dict) -> None:
    """B9-D1: an exception change needs a non-blank authorization (a letter or digit, single-line, no secret
    shape) like an unlock; `by` (default "api") is single-line text. Never echoes a value."""
    text = data["authorization"]
    if text is None or not has_text(text):
        raise _Refused(
            422, "authorization-required", detail="an exception change needs a non-blank authorization"
        )
    if data["by"] is not None and not has_text(data["by"]):
        raise _Refused(422, "invalid-exception", issues=[_issue("$.by", "required", "must not be blank")])
    _texts(data, ("authorization", "by"), "invalid-exception")
    _secrets({"authorization": text, "by": data["by"]}, "invalid-exception")


def _exc_journal(conn, action: str, exc_id: str, data: dict, fields: dict | None = None) -> dict:
    """One journal row (B9-D1) in the fixture audit.log line format: ts, action, exception_id, by, then the
    authorization; add / update carry the exception's fields (field order) under `fields` - flat keys would
    collide with the journal column keys (an exception field may be called `host`)."""
    line = {
        "ts": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "action": action,
        "exception_id": exc_id,
        "by": data["by"] or "api",
        "authorization": data["authorization"],
    }
    if fields is not None:
        line["fields"] = fields
    return {"line": line, "natural_key": journal(conn, line)}


@router.post("/exceptions", status_code=201, summary="Create a lock exception (authorization; journaled)")
def create_exception(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(ExceptionCreate, body, "invalid-exception")
        exc_id = data.pop("id")
        _exc_authorization(data)
        order = _check_exception(exc_id, data)
        with _db(request) as conn:
            if conn.execute("SELECT 1 FROM lock_exception WHERE id = %s", (exc_id,)).fetchone():
                raise _Refused(409, "exception-exists")
            sort = (
                data["sort_order"] if data["sort_order"] is not None else _next_order(conn, "lock_exception")
            )
            conn.execute(
                "INSERT INTO lock_exception (id, fields, field_order, sort_order) VALUES (%s, %s, %s, %s)",
                (exc_id, Jsonb(data["fields"]), order, sort),
            )
            _store_lanes(conn, exc_id, data["fields"], order)
            entry = _exc_journal(conn, "exception-add", exc_id, data, {k: data["fields"][k] for k in order})
            return {**_one(conn, "lock_exceptions", exc_id, "id"), "journal": entry}

    return _run(write)


@router.put("/exceptions/{exc_id}", summary="Replace a lock exception (authorization; journaled)")
def put_exception(request: Request, exc_id: str, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(ExceptionWrite, body, "invalid-exception")
        _exc_authorization(data)
        order = _check_exception(exc_id, data)
        with _db(request) as conn:
            row = conn.execute(
                "SELECT sort_order, fields, field_order FROM lock_exception WHERE id = %s FOR UPDATE",
                (exc_id,),
            ).fetchone()
            if row is None:
                raise _Refused(404, "exception-not-found")
            sort = data["sort_order"] if data["sort_order"] is not None else row[0]
            if (sort, data["fields"], order) == (row[0], row[1], list(row[2])):  # nothing changes: no row
                return {**_one(conn, "lock_exceptions", exc_id, "id"), "journal": None}
            conn.execute(
                "UPDATE lock_exception SET fields = %s, field_order = %s, sort_order = %s WHERE id = %s",
                (Jsonb(data["fields"]), order, sort, exc_id),
            )
            _store_lanes(conn, exc_id, data["fields"], order)
            entry = _exc_journal(
                conn, "exception-update", exc_id, data, {k: data["fields"][k] for k in order}
            )
            return {**_one(conn, "lock_exceptions", exc_id, "id"), "journal": entry}

    return _run(write)


@router.delete("/exceptions/{exc_id}", summary="Revoke a lock exception (authorization; journaled)")
def delete_exception(request: Request, exc_id: str, body: dict = Body(...)):  # noqa: B008
    def write():
        data = _parse(ExceptionDelete, body, "invalid-exception")
        _exc_authorization(data)
        with _db(request) as conn:
            if (
                conn.execute("DELETE FROM lock_exception WHERE id = %s RETURNING id", (exc_id,)).fetchone()
                is None
            ):
                raise _Refused(404, "exception-not-found")
            entry = _exc_journal(conn, "exception-remove", exc_id, data)
        return {"id": exc_id, "deleted": True, "journal": entry}

    return _run(write)


# ------------------------------------------------------------------------------------------- settings


def _read_only(key: str) -> bool:
    return key.startswith("lock.") or (key.startswith("migration.") and key != "migration.switched")


@router.get("/settings", summary="All settings as {key: value}")
def list_settings(request: Request) -> dict:
    with _db(request) as conn:
        conn.execute(READ_TX)
        return dict(conn.execute("SELECT key, value FROM setting ORDER BY key").fetchall())


@router.get("/settings/{key}", summary="One setting")
def get_setting(request: Request, key: str):
    with _db(request) as conn:
        conn.execute(READ_TX)
        row = conn.execute("SELECT value FROM setting WHERE key = %s", (key,)).fetchone()
    if row is None:
        return JSONResponse({"error": "setting-not-found"}, status_code=404)
    return {"key": key, "value": row[0]}


@router.put("/settings/{key}", summary="Write a setting (lock.* read-only; migration.switched false -> true)")
def put_setting(request: Request, key: str, body: dict = Body(...)):  # noqa: B008
    def write():
        if _read_only(key):
            raise _Refused(422, "read-only-setting", detail="lock.* and migration.* are not writable here")
        if not SETTING_KEY_RE.fullmatch(key):
            raise _Refused(
                422, "invalid-setting", issues=[_issue("$.key", "structure", "dotted lower-case key")]
            )
        value = _parse(SettingWrite, body, "invalid-setting")["value"]
        with _db(request) as conn:
            if key == "migration.switched":
                if not isinstance(value, bool):
                    raise _Refused(
                        422, "invalid-setting", issues=[_issue("$.value", "structure", "must be a boolean")]
                    )
                cur = conn.execute("SELECT value FROM setting WHERE key = %s FOR UPDATE", (key,)).fetchone()[
                    0
                ]
                if cur is True and value is False:
                    raise _Refused(
                        422, "use-unswitch", detail="true -> false only via POST /v1/migration/unswitch"
                    )
                if cur is not value:
                    conn.execute("UPDATE setting SET value = 'true'::jsonb WHERE key = %s", (key,))
                    log.warning("migration.switched set to true id=%s", request.state.request_id)
                return {"key": key, "value": value}
            _secrets({k: value for k in key.split(".")[-1:]}, "invalid-setting")
            conn.execute(
                "INSERT INTO setting (key, value) VALUES (%s, %s)"
                " ON CONFLICT (key) DO UPDATE SET value = EXCLUDED.value",
                (key, Jsonb(value)),
            )
            return {"key": key, "value": value}

    return _run(write)


# ------------------------------------------------------------------------------------------- artifact texts


def _slot(slot_id: str) -> tuple[str, str] | None:
    artifact, _, slot = slot_id.partition(".")
    return (artifact, slot) if (artifact, slot) in snapshot.TEXT_SLOTS else None


@router.get("/artifact-texts", summary="The artifact-text slots that are set")
def list_artifact_texts(request: Request) -> list[dict]:
    with _db(request) as conn:
        conn.execute(READ_TX)
        return _all(conn, "artifact_texts")


@router.get("/artifact-texts/{slot_id}", summary="One artifact-text slot (artifact.slot)")
def get_artifact_text(request: Request, slot_id: str):
    slot = _slot(slot_id)
    if slot is None:
        return JSONResponse({"error": "artifact-text-not-found"}, status_code=404)
    with _db(request) as conn:
        conn.execute(READ_TX)
        found = next((t for t in _all(conn, "artifact_texts") if (t["artifact"], t["slot"]) == slot), None)
    return found or JSONResponse({"error": "artifact-text-not-found"}, status_code=404)


@router.put("/artifact-texts/{slot_id}", summary="Write a fixed artifact-text slot")
def put_artifact_text(request: Request, slot_id: str, body: dict = Body(...)):  # noqa: B008
    def write():
        slot = _slot(slot_id)
        if slot is None:
            raise _Refused(422, "unknown-slot", slots=[f"{a}.{s}" for a, s in snapshot.TEXT_SLOTS])
        text = _parse(ArtifactTextWrite, body, "invalid-artifact-text")["body"]
        _validated(
            "artifact_texts", {"artifact": slot[0], "slot": slot[1], "body": text}, "invalid-artifact-text"
        )
        lines = text.split("\n") if text else []
        with _db(request) as conn:
            conn.execute(
                "INSERT INTO artifact_text (artifact, slot, body) VALUES (%s, %s, %s)"
                " ON CONFLICT (artifact, slot) DO UPDATE SET body = EXCLUDED.body",
                (slot[0], slot[1], lines),
            )
        return {"artifact": slot[0], "slot": slot[1], "body": text}

    return _run(write)


# ------------------------------------------------------------------------------------------- unswitch


@router.post("/migration/unswitch", summary="migration.switched true -> false (c3-a1; audited event)")
def unswitch(request: Request, body: dict = Body(...)):  # noqa: B008
    def write():
        text = _parse(Unswitch, body, "invalid-request")["authorization"]
        if not has_text(text):
            raise _Refused(
                422, "invalid-request", issues=[_issue("$.authorization", "required", "must not be blank")]
            )
        _texts({"authorization": text}, ("authorization",), "invalid-request")
        _secrets({"authorization": text}, "invalid-request")
        try:
            with _db(request) as conn:
                changed = conn.execute("SELECT msm_unswitch(%s)", (text,)).fetchone()[0]
        except psycopg.errors.InvalidParameterValue:
            raise _Refused(
                422, "invalid-request", issues=[_issue("$.authorization", "required", "must not be blank")]
            ) from None
        if changed:
            log.warning("migration unswitched id=%s", request.state.request_id)
        return {"switched": False, "changed": bool(changed)}

    return _run(write)
