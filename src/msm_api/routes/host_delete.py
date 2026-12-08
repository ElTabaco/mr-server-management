"""DELETE /v1/hosts/{name}[?force=true] (plan 1.6 Delete, A3, D11; rw token).

mentions = every OTHER record naming the host by name, alias or IP (msm_api.mentions.find without the host's
own rows). Without force and mentions != [] -> 409 {error: mentions, mentions}; nothing changes.
Otherwise ONE transaction (the host row locked FOR UPDATE):
1. For each lane linking the host (msm_inventory.lanes via mentions.lane_links): remove that lane's keys from
   the exception's `fields` and `field_order`; delete the exception when no field is left, or when no lane
   is left of an exception that had lanes (it belonged to this host only).
2. Remove elements equal to the name/aliases/IPs from other hosts' artifact_entry.names.
3. service.endpoint_url naming the host (name/alias, as value or URL host part - the lane rule) -> NULL
   (its source goes with it; the provenance trigger drops it).
4. Free text naming the name/aliases (msm_find_mentions kind free_text) -> "[former-server]" (whole-token,
   case-insensitive, also inside JSON keys and string leaves). IP mentions are only listed (`ip_mentions`):
   a reused IP belongs to the new host. History rows of other hosts (events, lock_audit) are never rewritten.
5. DELETE the host (every host_id row cascades; its lock_audit rows become host_id NULL), then
   msm_purge_audit_mentions(name + aliases) deletes the lock_audit rows with host_id NULL naming the host.
Response: {deleted, counts (rows per table removed with the host), stripped_lanes, deleted_exceptions,
rewritten (free-text fields), artifact_names_removed, services_cleared, audit_rows_purged, ip_mentions}.
"""

from __future__ import annotations

import re

import psycopg
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from psycopg import sql
from psycopg.types.json import Jsonb

from msm_api import mentions
from msm_api.errors import db_error
from msm_inventory import lanes

router = APIRouter(tags=["hosts"])

FORMER = "[former-server]"
CASCADE = (
    "host_alias",
    "network_interface",
    "access_method",
    "ssh_host_option",
    "artifact_entry",
    "vault_row",
    "doc_link",
    "hardware",
    "os_info",
    "storage_volume",
    "service",
    "event",
    "llm_server",
    "host_lock",
    "lock_exception_lane",
)


def _token_re(terms: list[str]) -> re.Pattern:
    """Python form of msm_mention_pattern for host names (whole token; '.' after the name still matches)."""
    alt = "|".join(re.escape(t) for t in sorted(terms, key=len, reverse=True))
    return re.compile(rf"(?<![a-z0-9_-])(?:{alt})(?![a-z0-9_-])", re.IGNORECASE)


def _scrub(value, pattern: re.Pattern):
    if isinstance(value, str):
        return pattern.sub(FORMER, value)
    if isinstance(value, list):
        return [_scrub(x, pattern) for x in value]
    if isinstance(value, dict):
        return {_scrub(k, pattern): _scrub(x, pattern) for k, x in value.items()}
    return value


def _row_key(conn, table: str) -> list[str]:
    """The columns behind msm_find_mentions' row_ref: id, else seq, else the primary key in index order."""
    cols = {
        r[0]
        for r in conn.execute(
            "SELECT attname FROM pg_attribute"
            " WHERE attrelid = %s::regclass AND attnum > 0 AND NOT attisdropped",
            (f"public.{table}",),
        )
    }
    for c in ("id", "seq"):
        if c in cols:
            return [c]
    return [
        r[0]
        for r in conn.execute(
            "SELECT a.attname FROM pg_index i"
            " CROSS JOIN LATERAL unnest(i.indkey) WITH ORDINALITY AS k(attnum, ord)"
            " JOIN pg_attribute a ON a.attrelid = i.indrelid AND a.attnum = k.attnum"
            " WHERE i.indrelid = %s::regclass AND i.indisprimary ORDER BY k.ord",
            (f"public.{table}",),
        )
    ]


def _rewrite_free_text(conn, rows: list[dict], pattern: re.Pattern) -> list[dict]:
    done = []
    for m in rows:
        keys = _row_key(conn, m["table"])
        parts = m["row"].split(":", len(keys) - 1)
        where = sql.SQL(" AND ").join(sql.SQL("{}::text = %s").format(sql.Identifier(k)) for k in keys)
        ident = sql.Identifier(m["field"])
        table = sql.Identifier(m["table"])
        found = conn.execute(
            sql.SQL("SELECT {} FROM {} WHERE ").format(ident, table) + where, parts
        ).fetchone()
        if found is None:
            continue
        value = found[0]
        new = _scrub(value, pattern)
        if new == value:
            continue
        param = (
            Jsonb(new)
            if isinstance(new, dict) or (isinstance(new, list) and m["table"] == "llm_server")
            else new
        )
        conn.execute(sql.SQL("UPDATE {} SET {} = %s WHERE ").format(table, ident) + where, [param, *parts])
        done.append({"table": m["table"], "row": m["row"], "field": m["field"]})
    return done


def _delete(conn, name: str, force: bool) -> dict | JSONResponse:
    row = conn.execute("SELECT id FROM host WHERE name = %s FOR UPDATE", (name,)).fetchone()
    if row is None:
        return JSONResponse({"error": "host-not-found"}, status_code=404)
    hid = row[0]
    tokens = mentions.host_tokens(conn)[name]
    aliases = [r[0] for r in conn.execute("SELECT alias FROM host_alias WHERE host_id = %s", (hid,))]
    names = [name, *aliases]
    ips = [t for t in tokens if t not in names]
    found = [m for m in mentions.find(conn, name) if not m["own"]]
    if found and not force:
        return JSONResponse({"error": "mentions", "mentions": found}, status_code=409)
    conn.execute("SELECT id FROM lock_exception FOR UPDATE")
    counts = {  # rows that go with the host (counted before the lane strip deletes exceptions)
        t: conn.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE host_id = %s").format(sql.Identifier(t)), (hid,)
        ).fetchone()[0]
        for t in CASCADE
    }
    # 1. lanes
    links = [x for x in mentions.lane_links(conn) if x["host"] == name]
    stripped, deleted_exc = [], []
    for exc_id in dict.fromkeys(x["exception"] for x in links):
        fields, order = conn.execute(
            "SELECT fields, field_order FROM lock_exception WHERE id = %s", (exc_id,)
        ).fetchone()
        drop = {k for x in links if x["exception"] == exc_id for k in x["keys"]}
        stripped += [
            {"exception": exc_id, "lane": x["lane"], "keys": x["keys"]}
            for x in links
            if x["exception"] == exc_id
        ]
        fields = {k: v for k, v in fields.items() if k not in drop}
        order = [k for k in order if k not in drop]
        others = {t: v for t, v in mentions.host_tokens(conn).items() if t != name}
        left = lanes.lanes({k: fields[k] for k in order if k in fields} | fields, others)
        if not fields or not left:
            conn.execute("DELETE FROM lock_exception WHERE id = %s", (exc_id,))
            deleted_exc.append(exc_id)
        else:
            conn.execute(
                "UPDATE lock_exception SET fields = %s, field_order = %s WHERE id = %s",
                (Jsonb(fields), order, exc_id),
            )
    # 2. other hosts' artifact names
    removed = 0
    for art, owner, entry in conn.execute(
        "SELECT artifact, host_id, names FROM artifact_entry WHERE host_id <> %s AND names && %s",
        (hid, tokens),
    ).fetchall():
        keep = [n for n in entry if n not in tokens]
        removed += len(entry) - len(keep)
        conn.execute(
            "UPDATE artifact_entry SET names = %s WHERE artifact = %s AND host_id = %s", (keep, art, owner)
        )
    # 3. service URLs
    cleared = []
    for sid, sname, url in conn.execute(
        "SELECT id, name, endpoint_url FROM service"
        " WHERE endpoint_url IS NOT NULL AND (host_id IS NULL OR host_id <> %s)",
        (hid,),
    ).fetchall():
        if lanes.linked_host(url, {name: names}) is not None:
            conn.execute("UPDATE service SET endpoint_url = NULL WHERE id = %s", (sid,))
            cleared.append(sname)
    # 4. free text (names/aliases only); IP mentions listed
    pattern = _token_re(names)
    free = [m for t in names for m in mentions.find(conn, t) if not m["own"] and m["kind"] == "free_text"]
    rewritten = _rewrite_free_text(conn, free, pattern)
    ip_mentions = [m for ip in ips for m in mentions.find(conn, ip) if not m["own"]]
    # 5. the host and its orphaned audit rows
    counts["host"] = conn.execute("DELETE FROM host WHERE id = %s", (hid,)).rowcount
    purged = conn.execute("SELECT msm_purge_audit_mentions(%s)", (names,)).fetchone()[0]
    return {
        "deleted": name,
        "counts": {k: v for k, v in counts.items() if v},
        "stripped_lanes": stripped,
        "deleted_exceptions": deleted_exc,
        "rewritten": rewritten,
        "artifact_names_removed": removed,
        "services_cleared": cleared,
        "audit_rows_purged": purged,
        "ip_mentions": ip_mentions,
    }


@router.delete("/hosts/{name}", summary="Delete a host (409 with mentions unless force)")
def delete_host(request: Request, name: str, force: bool = False):
    try:
        with request.app.state.db.connection() as conn:
            return _delete(conn, name, force)  # a refusal returns before the first write
    except psycopg.Error as exc:
        return db_error(exc)
