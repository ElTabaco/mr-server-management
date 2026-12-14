"""POST /v1/hosts/{name}/rename {new_name, aliases?: {old: new}, secret_refs?: "keep" | "rename"}
(plan 1.6 Rename, A3, c2-e1; rw token).

Refused, nothing written: unknown host -> 404; host UNLOCKED -> 409 relock-first; new name/alias
invalid, an alias key that is not an alias of this host, or a bad decision -> 422; name/alias taken by
another host -> 409 name-taken; an access ref containing an old token (UPPER_SNAKE, `_`-delimited)
without `secret_refs` -> 409 secret-refs-decision with the refs.

ONE transaction (host, its exceptions and every artifact_entry row locked FOR UPDATE). Tokens = the old
name and every renamed alias (old -> new):
1. host.name := new_name (id stable), then alias rows renamed (so an alias may take the old name); an alias
   equal to new_name is dropped; renaming that same alias in the call -> 422.
2. Rewrites: values of the host's lane keys (exact value, or the URL host part incl. `<token>.<domain>`),
   artifact_entry.names elements of ALL hosts and artifacts (duplicates dropped), ssh_host_option
   HostKeyAlias/HostName values, llm_server.record_name, service.endpoint_url host part (new source
   {kind: api, ref: "api:POST /v1/hosts/{name}/rename:<request-id>", at: now}); with
   secret_refs = rename the token inside sudo_secret_ref/credential_ref of this host.
3. Lanes recomputed with msm_inventory.lanes; a different lane set -> rollback, 500 lane-drift.
4. Event (kind rename, detail {old, new, aliases}) on the host. lock_audit/events stay (history, A3).
Response: {renamed: {old, new}, changed: {table: rows}, followups: [{kind, ...}]}: every remaining
non-history mention of an old token (T14B:r1; kind structured - e.g. device_hostname, another host's llm
endpoint - or free_text incl. doc links; never rewritten), the host's doc links, known_hosts (HostKeyAlias
changed), secret_store_key (refs renamed: run rename-secret-key.py FIRST), llm_provider_keys (record_name
changed). Aliases can be renamed only; adding or dropping one has no API path (B7-N2).
"""

from __future__ import annotations

import datetime as dt
import re

import psycopg
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse
from psycopg.types.json import Jsonb

from msm_api import mentions
from msm_api.errors import db_error
from msm_inventory import lanes
from msm_inventory import validate as v

router = APIRouter(tags=["hosts"])

URL_HEAD = r"^([A-Za-z][A-Za-z0-9+.-]*://(?:[^@/?#]*@)?)"


class _Refused(Exception):
    def __init__(self, status: int, error: str, **extra) -> None:
        super().__init__(error)
        self.response = JSONResponse({"error": error, **extra}, status_code=status)


class _Drift(Exception):
    pass


def _snake(token: str) -> str:
    return re.sub(r"[^A-Za-z0-9]+", "_", token).upper()


def _rewrite(value: object, tokens: dict[str, str]) -> object:
    """VALUE with a token replaced when VALUE is the token or a URL whose host part is it (or
    <token>.<domain>) - exactly the values the lane rule links (lanes.linked_host decides)."""
    if not isinstance(value, str):
        return value
    for old, new in tokens.items():
        if value == old:
            return new
        if lanes.linked_host(value, {"h": [old]}) is None:
            continue
        m = re.match(URL_HEAD + re.escape(old) + r"(?=[.:/?#]|$)", value, re.IGNORECASE)
        if m:
            return m.group(1) + new + value[m.end() :]
    return value


def _ref_rewrite(ref: str | None, tokens: dict[str, str]) -> str | None:
    if ref is None:
        return None
    for old, new in tokens.items():
        ref = re.sub(rf"(?<![A-Z0-9]){re.escape(_snake(old))}(?![A-Z0-9])", _snake(new), ref)
    return ref


def _check_body(body: object) -> tuple[str, dict[str, str], str | None]:
    if not isinstance(body, dict) or set(body) - {"new_name", "aliases", "secret_refs"}:
        raise _Refused(422, "invalid-rename", detail="keys: new_name, aliases, secret_refs")
    new_name, aliases, decision = body.get("new_name"), body.get("aliases") or {}, body.get("secret_refs")
    issues = []
    try:
        v.check("host_name", new_name)
    except v.ValidationError as exc:
        issues.append({"path": "$.new_name", "kind": "host_name", "reason": exc.reason})
    if not isinstance(aliases, dict):
        issues.append({"path": "$.aliases", "kind": "structure", "reason": "an object {old: new}"})
        aliases = {}
    for old, new in aliases.items():
        try:
            v.check("alias", new)
        except v.ValidationError as exc:
            issues.append({"path": f"$.aliases.{old}", "kind": "alias", "reason": exc.reason})
    if decision not in (None, "keep", "rename"):
        issues.append({"path": "$.secret_refs", "kind": "enum", "reason": "keep or rename"})
    if issues:
        raise _Refused(422, "invalid-rename", issues=issues)
    return new_name, dict(aliases), decision


def _lane_set(conn) -> set:
    ids = dict(conn.execute("SELECT name, id FROM host"))
    return {(x["exception"], x["lane"], ids[x["host"]], tuple(x["keys"])) for x in mentions.lane_links(conn)}


def _rename(conn, name: str, new_name: str, aliases: dict, decision: str | None, stamp: dict) -> dict:
    row = conn.execute("SELECT id FROM host WHERE name = %s FOR UPDATE", (name,)).fetchone()
    if row is None:
        raise _Refused(404, "host-not-found")
    hid = row[0]
    state = conn.execute("SELECT state FROM host_lock WHERE host_id = %s", (hid,)).fetchone()
    if state is not None and state[0] != "LOCKED":
        raise _Refused(409, "relock-first", detail="rename needs a LOCKED host")
    own = [r[0] for r in conn.execute("SELECT alias FROM host_alias WHERE host_id = %s ORDER BY ord", (hid,))]
    unknown = sorted(set(aliases) - set(own))
    if unknown:
        issues = [{"path": "$.aliases", "kind": "reference", "reason": "not an alias of this host"}]
        raise _Refused(422, "invalid-rename", issues=issues)
    if aliases.get(new_name, new_name) != new_name:
        issues = [{"path": "$.aliases", "kind": "reference", "reason": "the new name cannot also be renamed"}]
        raise _Refused(422, "invalid-rename", issues=issues)
    tokens = {name: new_name} | {o: n for o, n in aliases.items() if o != n}
    if new_name == name and len(tokens) == 1:
        raise _Refused(422, "invalid-rename", detail="nothing to rename")
    tokens = {o: n for o, n in tokens.items() if o != n}
    if any(conn.execute("SELECT msm_reserved_word(%s)", (n,)).fetchone()[0] for n in tokens.values()):
        raise _Refused(409, "reserved-name", detail="a journal action, event kind or source word (B12:d2)")
    for new in tokens.values():
        taken = conn.execute(
            "SELECT 1 FROM host WHERE name = %s AND id <> %s"
            " UNION ALL SELECT 1 FROM host_alias WHERE alias = %s AND host_id <> %s",
            (new, hid, new, hid),
        ).fetchone()
        if taken:
            raise _Refused(409, "name-taken", detail="the new name or alias is taken by another host")
    refs = sorted(
        {
            ref
            for pair in conn.execute(
                "SELECT credential_ref, sudo_secret_ref FROM access_method WHERE host_id = %s", (hid,)
            )
            for ref in pair
            if ref and _ref_rewrite(ref, tokens) != ref
        }
    )
    if refs and decision is None:
        raise _Refused(409, "secret-refs-decision", refs=refs, detail='send secret_refs "keep" or "rename"')
    conn.execute("SELECT id FROM lock_exception FOR UPDATE")
    conn.execute("SELECT host_id FROM artifact_entry FOR UPDATE")
    lanes_before = _lane_set(conn)
    my_lanes = [x for x in mentions.lane_links(conn) if x["host"] == name]
    changed: dict[str, int] = {}

    def count(table: str, n: int) -> None:
        if n:
            changed[table] = changed.get(table, 0) + n

    # (1) name, then aliases (an alias may take the old name, T14B:r2)
    conn.execute("DELETE FROM host_alias WHERE host_id = %s AND alias = %s", (hid, new_name))
    count("host", conn.execute("UPDATE host SET name = %s WHERE id = %s", (new_name, hid)).rowcount)
    for old, new in aliases.items():
        if old != new:
            count(
                "host_alias",
                conn.execute(
                    "UPDATE host_alias SET alias = %s WHERE host_id = %s AND alias = %s", (new, hid, old)
                ).rowcount,
            )
    # (2) token rewrites
    for exc_id in sorted({x["exception"] for x in my_lanes}):
        fields = conn.execute("SELECT fields FROM lock_exception WHERE id = %s", (exc_id,)).fetchone()[0]
        keys = {k for x in my_lanes if x["exception"] == exc_id for k in x["keys"]}
        new_fields = {k: (_rewrite(val, tokens) if k in keys else val) for k, val in fields.items()}
        if new_fields != fields:
            conn.execute("UPDATE lock_exception SET fields = %s WHERE id = %s", (Jsonb(new_fields), exc_id))
            count("lock_exception", 1)
    # the host's own ssh_config entry BEFORE its patterns are rewritten (I14:r13 / REL-7: the comment lead is
    # matched over the entry's old Host patterns)
    ssh_row = conn.execute(
        "SELECT comment_before, names FROM artifact_entry WHERE host_id = %s AND artifact = 'ssh_config'",
        (hid,),
    ).fetchone()
    for art, host_id, names in conn.execute("SELECT artifact, host_id, names FROM artifact_entry").fetchall():
        new_names = list(dict.fromkeys(tokens.get(n, n) for n in names))
        if new_names != names:
            conn.execute(
                "UPDATE artifact_entry SET names = %s WHERE artifact = %s AND host_id = %s",
                (new_names, art, host_id),
            )
            count("artifact_entry", 1)
    # T59B: the ssh_config parser attributes a host comment by its leading `# <Host pattern>`; the leading
    # old pattern of the host's OWN ssh_config comment lines follows the rename (the rest stays free text).
    # REL-2 / I14:r13 / REL-7: the rewrite uses the parser's split rule over the entry's OLD Host patterns
    # only (validate.rename_ssh_host_comment - the set the parser and PUT .../artifacts/ssh_config use) and
    # rewrites a line only when its matched pattern is renamed, so a line that started the host's comment
    # before the rename still starts it after; a host name or alias that is no pattern never decides.
    if ssh_row is not None:
        new_comment = [v.rename_ssh_host_comment(line, tokens, ssh_row[1]) for line in ssh_row[0]]
        if new_comment != ssh_row[0]:
            conn.execute(
                "UPDATE artifact_entry SET comment_before = %s"
                " WHERE host_id = %s AND artifact = 'ssh_config'",
                (new_comment, hid),
            )
            count("artifact_entry.comment_before", 1)
    keyalias = False
    for oid, keyword, value in conn.execute(
        "SELECT id, keyword, value FROM ssh_host_option WHERE lower(keyword) IN ('hostkeyalias', 'hostname')"
    ).fetchall():
        if value in tokens:
            conn.execute("UPDATE ssh_host_option SET value = %s WHERE id = %s", (tokens[value], oid))
            count("ssh_host_option", 1)
            keyalias = keyalias or keyword.lower() == "hostkeyalias"
    record = False
    for old, new in tokens.items():
        n = conn.execute("UPDATE llm_server SET record_name = %s WHERE record_name = %s", (new, old)).rowcount
        count("llm_server", n)
        record = record or bool(n)
    for sid, url, src in conn.execute(
        "SELECT id, endpoint_url, sources FROM service WHERE endpoint_url IS NOT NULL"
    ).fetchall():
        new_url = _rewrite(url, tokens)
        if new_url != url:
            conn.execute(
                "UPDATE service SET endpoint_url = %s, sources = %s WHERE id = %s",
                (new_url, Jsonb(src | {"endpoint_url": stamp}), sid),
            )
            count("service", 1)
    if decision == "rename" and refs:
        for aid, cred, sudo in conn.execute(
            "SELECT id, credential_ref, sudo_secret_ref FROM access_method WHERE host_id = %s", (hid,)
        ).fetchall():
            conn.execute(
                "UPDATE access_method SET credential_ref = %s, sudo_secret_ref = %s WHERE id = %s",
                (_ref_rewrite(cred, tokens), _ref_rewrite(sudo, tokens), aid),
            )
            count("access_method", 1)
    # (3) lanes unchanged
    if _lane_set(conn) != lanes_before:
        raise _Drift
    # (4) event
    conn.execute(
        "INSERT INTO event (host_id, kind, action, detail) VALUES (%s, 'rename', 'rename', %s)",
        (hid, Jsonb({"old": name, "new": new_name, "aliases": {o: n for o, n in aliases.items() if o != n}})),
    )
    followups = []
    for old in tokens:  # every mention rename did not rewrite (T14B:r1); history stays as written (A3)
        for m in mentions.find(conn, old):
            if m["kind"] == "history" or m["own"] or m["table"] == "lock_exception_lane":
                continue
            kind = "structured" if m["kind"] == "structured" and m["table"] != "doc_link" else "free_text"
            followups.append({"kind": kind, "table": m["table"], "row": m["row"], "field": m["field"]})
    followups += [
        {"kind": "doc_link", "target": t}
        for (t,) in conn.execute("SELECT target FROM doc_link WHERE host_id = %s ORDER BY id", (hid,))
    ]
    if keyalias:
        followups.append(
            {"kind": "known_hosts", "detail": "HostKeyAlias changed: re-label the known_hosts entry"}
        )
    if decision == "rename" and refs:
        followups.append(
            {"kind": "secret_store_key", "detail": "run rename-secret-key.py FIRST", "refs": refs}
        )
    if record:
        followups.append(
            {"kind": "llm_provider_keys", "detail": "record_name changed: update Hermes provider keys"}
        )
    return {"renamed": {"old": name, "new": new_name}, "changed": changed, "followups": followups}


@router.post("/hosts/{name}/rename", summary="Rename a host (one transaction, every structured place)")
def rename_host(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    try:
        new_name, aliases, decision = _check_body(body)
        at = dt.datetime.now(dt.UTC).isoformat(timespec="microseconds").replace("+00:00", "Z")
        ref = f"api:POST /v1/hosts/{{name}}/rename:{request.state.request_id}"
        with request.app.state.db.connection() as conn:
            return _rename(conn, name, new_name, aliases, decision, {"kind": "api", "ref": ref, "at": at})
    except _Refused as exc:
        return exc.response
    except _Drift:
        return JSONResponse({"error": "lane-drift", "detail": "lanes changed; rolled back"}, status_code=500)
    except psycopg.errors.UniqueViolation:
        return JSONResponse({"error": "name-taken"}, status_code=409)
    except psycopg.Error as exc:
        return db_error(exc)
