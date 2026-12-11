"""DELETE /v1/hosts/{name}[?force=true] (plan 1.6 Delete, A3, D11, decision B8-D1; rw token).

Refused, nothing written: unknown host -> 404; host UNLOCKED -> 409 relock-first (T14C:d4, like rename).
Terms = msm_host_terms(host id) (B10-D1, derived in the database, never a client word): the name, every
alias and every FORMER name/alias (rename events of the host, host_text of its journal rows) that no other
host holds now; all-digit/dot names are IP-like and only listed. mentions = every OTHER record naming a term
or an interface IP (msm_api.mentions.find + msm_find_mentions for former names, the host's own rows
dropped). Without force and mentions != [] -> 409 {error: mentions, mentions}. A term that is a reserved
word (journal action, event kind/action, source; msm_reserved_word) -> 409 reserved-name, nothing written.
Otherwise ONE transaction (the host row locked FOR UPDATE):
1. For each lane linking the host (msm_inventory.lanes via mentions.lane_links): remove that lane's keys from
   the exception's `fields` and `field_order`; delete the exception when no field is left, or when no lane
   is left of an exception that had lanes (it belonged to this host only). Each change writes ONE journal row
   exception-update (with the remaining fields) / exception-remove (B10-D3, B9-D1 line format, by api).
2. Remove elements equal to a term or IP from other hosts' artifact_entry.names.
3. service.endpoint_url naming the host (a term, as value or URL host part - the lane rule) -> NULL.
4.+5. msm_force_delete_host(host id) (SECURITY DEFINER, B10-D1): deletes the host's own journal rows and the
   host-less rows whose host_text names a term, deletes the host (every host_id row cascades) and scrubs the
   terms in an allow-list of FREE-TEXT columns of lock_audit/host_lock/backup_run/event (never action, kind,
   source, by_user, host_text, timestamps or JSON keys). Every other table is scrubbed here ("removal = no
   traces", B8-D1), each cell in a savepoint. IP mentions are only listed (`ip_mentions`): a reused IP belongs
   to the new host. Note (B10:d1): scrubbing another UNLOCKED host's unlocked_for makes the next registry
   generation relock it (its local task text differs) - fail-safe, documented for the owner in T52.
6. Postcondition: msm_find_mentions(term) = [] for every term and the lanes of the other hosts are unchanged;
   otherwise (a cell a CHECK refuses, e.g. a service named like the host or a text that grows over the length
   limit, or a mention in a column that is never rewritten) everything rolls back -> 409
   {error: unscrubbable-mentions, mentions: [{table, row, field, kind}]}.
Response: {deleted, counts (rows per table removed with the host), stripped_lanes, deleted_exceptions,
rewritten (cells changed here), scrubbed (cells per table, counts only), artifact_names_removed,
services_cleared, audit_rows_purged, ip_mentions, exception_journal}. One WARNING log line with the request
id and the counts, never a name.
"""

from __future__ import annotations

import logging
import re

import psycopg
from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse
from psycopg import sql
from psycopg.types.json import Jsonb

from msm_api import mentions
from msm_api.errors import db_error
from msm_api.routes.resources import _exc_journal
from msm_inventory import lanes

router = APIRouter(tags=["hosts"])
log = logging.getLogger("msm.delete")

FORMER = "[former-server]"
PRIVILEGED = ("lock_audit", "host_lock", "backup_run", "event")  # rewritten by msm_force_delete_host only
LANE_AUTH = {"by": "api", "authorization": "host force delete: lane removed"}  # B10-D3, names no host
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
    "disk",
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


class _Refused(Exception):
    def __init__(self, status: int, body: dict) -> None:
        super().__init__(body.get("error"))
        self.response = JSONResponse(body, status_code=status)


def _col_type(conn, table: str, col: str) -> str:
    return conn.execute(
        "SELECT data_type FROM information_schema.columns"
        " WHERE table_schema = 'public' AND table_name = %s AND column_name = %s",
        (table, col),
    ).fetchone()[0]


def _rewrite_cells(conn, cells: list[dict], pattern: re.Pattern) -> tuple[list[dict], list[dict]]:
    """Scrub every cell in its own savepoint -> (done, refused); refused = a CHECK or privilege refused it."""
    done, refused = [], []
    for m in cells:
        keys = _row_key(conn, m["table"])
        parts = m["row"].split(":", len(keys) - 1)
        where = sql.SQL(" AND ").join(sql.SQL("{}::text = %s").format(sql.Identifier(k)) for k in keys)
        ident, table = sql.Identifier(m["field"]), sql.Identifier(m["table"])
        found = conn.execute(
            sql.SQL("SELECT {} FROM {} WHERE ").format(ident, table) + where, parts
        ).fetchone()
        if found is None:
            continue
        value = found[0]
        new = _scrub(value, pattern)
        if new == value:
            continue
        param = Jsonb(new) if _col_type(conn, m["table"], m["field"]) in ("jsonb", "json") else new
        try:
            with conn.transaction():
                conn.execute(
                    sql.SQL("UPDATE {} SET {} = %s WHERE ").format(table, ident) + where, [param, *parts]
                )
        except psycopg.Error:
            refused.append(m)
            continue
        done.append({"table": m["table"], "row": m["row"], "field": m["field"]})
    return done, refused


def _found(conn, term: str, hid: int | None = None) -> list[dict]:
    """msm_find_mentions(term) without the rows of host HID: [{table, row, field, kind}]."""
    return [
        {"table": t, "row": r, "field": fld, "kind": k}
        for t, r, fld, k, owner in conn.execute(
            "SELECT tbl, row_ref, field, kind, owner_host_id FROM msm_find_mentions(%s) ORDER BY 1, 2, 3",
            (term,),
        )
        if hid is None or owner != hid
    ]


def _lane_set(conn) -> set:
    return {(x["exception"], x["lane"], x["host"], tuple(x["keys"])) for x in mentions.lane_links(conn)}


def _delete(conn, name: str, force: bool) -> dict:
    row = conn.execute("SELECT id FROM host WHERE name = %s FOR UPDATE", (name,)).fetchone()
    if row is None:
        raise _Refused(404, {"error": "host-not-found"})
    hid = row[0]
    state = conn.execute("SELECT state FROM host_lock WHERE host_id = %s", (hid,)).fetchone()
    if state is not None and state[0] != "LOCKED":
        raise _Refused(409, {"error": "relock-first", "detail": "delete needs a LOCKED host"})
    tokens = mentions.host_tokens(conn)[name]
    derived = conn.execute("SELECT term, kind FROM msm_host_terms(%s)", (hid,)).fetchall()
    terms = [t for t, _k in derived]
    former = [t for t, k in derived if k == "former"]
    ips = [t for t in tokens if t not in terms]  # interface IPs and an all-digit/dot name: listed only
    found = [m for m in mentions.find(conn, name) if not m["own"]]
    found += [m | {"term": t, "own": False} for t in former for m in _found(conn, t, hid)]
    if found and not force:
        raise _Refused(409, {"error": "mentions", "mentions": found})
    if any(conn.execute("SELECT msm_reserved_word(%s)", (t,)).fetchone()[0] for t in terms):
        raise _Refused(
            409, {"error": "reserved-name", "detail": "a name of the host is a journal/event word"}
        )
    conn.execute("SELECT id FROM lock_exception FOR UPDATE")
    counts = {  # rows that go with the host (counted before the lane strip deletes exceptions)
        t: conn.execute(
            sql.SQL("SELECT count(*) FROM {} WHERE host_id = %s").format(sql.Identifier(t)), (hid,)
        ).fetchone()[0]
        for t in CASCADE
    }
    # 1. lanes
    links = [x for x in mentions.lane_links(conn) if x["host"] == name]
    stripped, deleted_exc, journal = [], [], []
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
            journal.append(_exc_journal(conn, "exception-remove", exc_id, LANE_AUTH))
        else:
            conn.execute(
                "UPDATE lock_exception SET fields = %s, field_order = %s WHERE id = %s",
                (Jsonb(fields), order, exc_id),
            )
            keys = [*order, *(k for k in fields if k not in order)]
            journal.append(
                _exc_journal(conn, "exception-update", exc_id, LANE_AUTH, {k: fields[k] for k in keys})
            )
    # 2. other hosts' artifact names
    removed = 0
    gone = [*tokens, *former]
    for art, owner, entry in conn.execute(
        "SELECT artifact, host_id, names FROM artifact_entry WHERE host_id <> %s AND names && %s",
        (hid, gone),
    ).fetchall():
        keep = [n for n in entry if n not in gone]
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
        if lanes.linked_host(url, {name: terms}) is not None:
            conn.execute("UPDATE service SET endpoint_url = NULL WHERE id = %s", (sid,))
            cleared.append(sname)
    ip_mentions = [m for ip in ips for m in mentions.find(conn, ip) if not m["own"]]
    # 4.+5. the host, its journal rows, the allow-listed free text of the privileged tables (B10-D1)
    others = {t: v for t, v in mentions.host_tokens(conn).items() if t != name}
    lanes_before = {x for x in _lane_set(conn) if x[2] in others}
    purged, scrubbed, refused = 0, {}, []
    for tbl, row_ref, field, outcome in conn.execute(
        "SELECT * FROM msm_force_delete_host(%s)", (hid,)
    ).fetchall():
        if outcome == "purged":
            purged += 1
        elif outcome == "scrubbed":
            scrubbed[tbl] = scrubbed.get(tbl, 0) + 1
        else:
            refused.append({"table": tbl, "row": row_ref, "field": field, "kind": "history"})
    counts["host"] = 1
    cells = {
        (m["table"], m["row"], m["field"]): m
        for t in terms
        for m in _found(conn, t)
        if m["table"] not in PRIVILEGED
    }
    rewritten, refused_here = (
        _rewrite_cells(conn, list(cells.values()), _token_re(terms)) if terms else ([], [])
    )
    refused += refused_here
    for m in rewritten:
        scrubbed[m["table"]] = scrubbed.get(m["table"], 0) + 1
    # 6. postcondition
    left = {(m["table"], m["row"], m["field"]): m for t in terms for m in _found(conn, t)}
    if left or refused:
        rows = {(m["table"], m["row"], m["field"]): m for m in [*refused, *left.values()]}
        raise _Refused(409, {"error": "unscrubbable-mentions", "mentions": list(rows.values())})
    if _lane_set(conn) != lanes_before:
        raise _Refused(409, {"error": "lane-drift", "detail": "scrubbing changed another host's lanes"})
    return {
        "deleted": name,
        "counts": {k: v for k, v in counts.items() if v},
        "stripped_lanes": stripped,
        "deleted_exceptions": deleted_exc,
        "rewritten": rewritten,
        "scrubbed": scrubbed,
        "artifact_names_removed": removed,
        "services_cleared": cleared,
        "audit_rows_purged": purged,
        "ip_mentions": ip_mentions,
        "exception_journal": journal,
    }


@router.delete("/hosts/{name}", summary="Delete a host (409 with mentions unless force)")
def delete_host(request: Request, name: str, force: bool = False):
    try:
        with request.app.state.db.connection() as conn:
            result = _delete(conn, name, force)  # any refusal raises: the transaction rolls back
    except _Refused as exc:
        return exc.response
    except psycopg.Error as exc:
        return db_error(exc)
    log.warning(
        "host deleted request_id=%s %s",
        request.state.request_id,
        " ".join(f"{k}={v}" for k, v in sorted(result["counts"].items())),
    )
    return result
