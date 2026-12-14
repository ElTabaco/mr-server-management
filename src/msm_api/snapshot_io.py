"""Snapshot <-> database (plan 1.4, 1.6). export(conn) reads the whole inventory as msm-snapshot/2.

Export rules (the inverse of the import, T12):
- Optional values are omitted where the snapshot form has no slot for them: interface `dhcp`/`reservation`,
  service `repo_url`, fact columns of hardware/os/storage/disks and LLM columns are emitted only when not
  NULL;
  `attributes` of access rows and LLM records only when not empty.
- `entity_types` is the catalogue of the database (migration seed + owner additions; T24B-FFIX-1).
- `lock_audit[].seq` is the 1-based position in the journal (ordered by the DB seq); `lock.lock_seq` is null
  when the state was never changed in the database (lock_seq 0) or was set by the import (the audit row at
  lock_seq has source `import`), else the journal position of that row.
- `lock_audit[].line` is rebuilt in `key_order` from the columns (parsers.lock_audit.COLUMN_KEYS) and details.
The result is normalized (snapshot.normalize).

import_initial(conn, doc, replace=) writes a validated snapshot into an EMPTY inventory (or, with replace,
after msm_import_reset()), in the caller's transaction, with the msm_app grants; refused (409 switched) once
migration.switched = true. Rows are built from fixed column tuples (INSERT_COLUMNS, B7:s1), never from
document keys. A non-null lock.lock_seq is refused (422; journal positions are not importable); a host with
lock = null gets the default LOCKED state and is listed in `locked_by_default` (B7:i2). LOCKED hosts get no
import audit row (export == input). Lock states are taken verbatim through msm_import_lock(): LOCKED ->
lock_seq 0; UNLOCKED ->
linked to the host's last journal line when that line is its `unlock`, else a new journal line
{action: "import", host, by: "msm-import", state, task} with source `import` is appended (the only case in
which an export differs from the imported snapshot). The entity-type catalogue is only extended.
diff(old, new) -> [{path, change: added|removed|changed}]; named top-level lists are keyed by identity.
"""

from __future__ import annotations

import datetime as dt

from psycopg import sql
from psycopg.types.json import Jsonb

from msm_inventory import snapshot
from msm_inventory.parsers.lock_audit import COLUMN_KEYS, natural_key

__all__ = ["ImportRefused", "diff", "export", "import_initial"]

HW_COLS = ("vendor", "model", "cpu", "cpu_cores", "cpu_threads", "memory_mb", "gpu", "arch")
OS_COLS = ("os_name", "os_version", "kernel", "arch")
STORAGE_COLS = ("mount", "fs", "size_bytes", "export_rule", "purpose")
DISK_COLS = ("name", "model", "size_bytes", "kind", "transport", "rotational")  # P2-D8, table disk (0006)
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
HOST_TEXT = ("device_hostname", "role", "purpose_restriction", "status", "notes_link")


def _rows(conn, sql: str, params: tuple = ()) -> list[dict]:
    cur = conn.execute(sql, params)
    names = [d.name for d in cur.description]
    return [dict(zip(names, row, strict=True)) for row in cur.fetchall()]


def _by_host(rows: list[dict]) -> dict[int, list[dict]]:
    out: dict[int, list[dict]] = {}
    for r in rows:
        out.setdefault(r.pop("host_id"), []).append(r)
    return out


def _fact(row: dict, cols: tuple) -> dict:
    out = {k: row[k] for k in cols if row.get(k) is not None}
    out["attributes"] = row["attributes"]
    out["sources"] = row["sources"]
    return out


def _settings(conn) -> dict:
    return dict(
        conn.execute("SELECT key, value FROM setting WHERE key LIKE 'lock.%' ORDER BY key").fetchall()
    )


def _artifact_texts(conn) -> list[dict]:
    return [
        {"artifact": r["artifact"], "slot": r["slot"], "body": "\n".join(r["body"])}
        for r in _rows(conn, "SELECT artifact, slot, body FROM artifact_text ORDER BY artifact, slot")
    ]


def _entity_types(conn) -> list[dict]:
    return _rows(
        conn,
        "SELECT name, applies_to, description, required_facts, attributes FROM entity_type ORDER BY name",
    )


def _groups(conn) -> list[dict]:
    out = []
    for g in _rows(conn, "SELECT * FROM host_group ORDER BY sort_order, name"):
        vault = None
        if g["vault_heading"] is not None or g["vault_intro"] or g["vault_columns"]:
            vault = {"heading": g["vault_heading"], "intro": g["vault_intro"], "columns": g["vault_columns"]}
        out.append(
            {
                "name": g["name"],
                "sort_order": g["sort_order"],
                "description": g["description"],
                "usage_rule": g["usage_rule"],
                "hard_restriction": g["hard_restriction"],
                "ssh_comment": g["ssh_comment"],
                "ssh_blank_after_comment": g["ssh_blank_after_comment"],
                "vault": vault,
                "attributes": g["attributes"],
            }
        )
    return out


def _audit(conn) -> tuple[list[dict], dict[int, int], dict[int, str]]:
    """(lock_audit entries, DB seq -> journal position, DB seq -> source)."""
    entries, position, source = [], {}, {}
    for pos, r in enumerate(_rows(conn, "SELECT * FROM lock_audit ORDER BY seq"), 1):
        cols = {key: r[col] for key, col in COLUMN_KEYS.items()}
        line = {k: (cols[k] if k in COLUMN_KEYS else r["details"].get(k)) for k in r["key_order"]}
        entries.append(
            {
                "seq": pos,
                "line": line,
                "key_order": list(r["key_order"]),
                "source": r["source"],
                "natural_key": r["natural_key"],
            }
        )
        position[r["seq"]], source[r["seq"]] = pos, r["source"]
    return entries, position, source


def _hosts(conn, position: dict[int, int], source: dict[int, str], host_id: int | None = None) -> list[dict]:
    """The hosts of the export; HOST_ID given -> that host only (PERF-1: every statement is filtered by it, so
    the cost is one host's rows, not the inventory's). The statements are static; HOST_ID is bound twice."""
    p = (host_id, host_id)
    aliases = _by_host(
        _rows(
            conn,
            "SELECT host_id, alias FROM host_alias WHERE (%s::bigint IS NULL OR host_id = %s)"
            " ORDER BY host_id, ord, alias",
            p,
        )
    )
    nics = _by_host(
        _rows(
            conn,
            "SELECT host_id, ifname, host(ip) AS ip, mac::text AS mac, kind, dhcp, reservation, is_primary,"
            " ord, attributes, sources FROM network_interface WHERE (%s::bigint IS NULL OR host_id = %s)"
            " ORDER BY host_id, ord, id",
            p,
        )
    )
    access = _by_host(
        _rows(
            conn,
            "SELECT host_id, protocol, port, credential_ref, sudo_secret_ref, password_login, attributes"
            " FROM access_method WHERE (%s::bigint IS NULL OR host_id = %s) ORDER BY host_id, ord, id",
            p,
        )
    )
    options = _by_host(
        _rows(
            conn,
            "SELECT host_id, keyword, value FROM ssh_host_option WHERE (%s::bigint IS NULL OR host_id = %s)"
            " ORDER BY host_id, ord",
            p,
        )
    )
    artifacts = _by_host(
        _rows(
            conn,
            "SELECT host_id, artifact, sort_order, names, comment_before FROM artifact_entry"
            " WHERE (%s::bigint IS NULL OR host_id = %s)",
            p,
        )
    )
    vault = {
        r.pop("host_id"): r
        for r in _rows(
            conn,
            "SELECT host_id, cells, sort_order FROM vault_row WHERE (%s::bigint IS NULL OR host_id = %s)",
            p,
        )
    }
    links = _by_host(
        _rows(
            conn,
            "SELECT host_id, kind, target, title FROM doc_link"
            " WHERE host_id IS NOT NULL AND (%s::bigint IS NULL OR host_id = %s) ORDER BY id",
            p,
        )
    )
    hardware = {
        r["host_id"]: r
        for r in _rows(conn, "SELECT * FROM hardware WHERE (%s::bigint IS NULL OR host_id = %s)", p)
    }
    os_info = {
        r["host_id"]: r
        for r in _rows(conn, "SELECT * FROM os_info WHERE (%s::bigint IS NULL OR host_id = %s)", p)
    }
    storage = _by_host(
        _rows(
            conn,
            "SELECT * FROM storage_volume WHERE (%s::bigint IS NULL OR host_id = %s)"
            " ORDER BY host_id, ord, id",
            p,
        )
    )
    disks = _by_host(
        _rows(
            conn,
            "SELECT * FROM disk WHERE (%s::bigint IS NULL OR host_id = %s) ORDER BY host_id, ord, id",
            p,
        )
    )
    llm = {
        r["host_id"]: r
        for r in _rows(conn, "SELECT * FROM llm_server WHERE (%s::bigint IS NULL OR host_id = %s)", p)
    }
    events = _by_host(
        _rows(
            conn,
            "SELECT host_id, kind, ord, detail, at_text, action, task, source FROM event"
            " WHERE host_id IS NOT NULL AND (%s::bigint IS NULL OR host_id = %s) ORDER BY host_id, ord, id",
            p,
        )
    )
    locks = {
        r["host_id"]: r
        for r in _rows(conn, "SELECT * FROM host_lock WHERE (%s::bigint IS NULL OR host_id = %s)", p)
    }
    out = []
    for h in _rows(
        conn,
        "SELECT h.*, g.name AS group_name FROM host h JOIN host_group g ON g.id = h.group_id"
        " WHERE (%s::bigint IS NULL OR h.id = %s) ORDER BY h.name",
        p,
    ):
        hid = h["id"]
        host: dict = {
            "name": h["name"],
            "entity_type": h["entity_type"],
            "group": h["group_name"],
            **{k: h[k] for k in HOST_TEXT},
            "is_container_host": h["is_container_host"],
            "aliases": [a["alias"] for a in aliases.get(hid, [])],
            "interfaces": [],
            "access": [],
            "ssh_options": [[o["keyword"], o["value"]] for o in options.get(hid, [])],
            "artifacts": {a.pop("artifact"): a for a in artifacts.get(hid, [])},
            "lock": None,
            "hardware": _fact(hardware[hid], HW_COLS) if hid in hardware else None,
            "os": _fact(os_info[hid], OS_COLS) if hid in os_info else None,
            "storage": [{**_fact(s, STORAGE_COLS), "ord": s["ord"]} for s in storage.get(hid, [])],
            "disks": [{**_fact(d, DISK_COLS), "ord": d["ord"]} for d in disks.get(hid, [])],
            "llm": None,
            "vault_row": vault.get(hid),
            "doc_links": links.get(hid, []),
            "events": [{k: v for k, v in e.items() if v is not None} for e in events.get(hid, [])],
            "attributes": h["attributes"],
            "sources": h["sources"],
        }
        for nic in nics.get(hid, []):
            host["interfaces"].append(
                {k: v for k, v in nic.items() if v is not None or k not in ("dhcp", "reservation")}
            )
        for acc in access.get(hid, []):
            attrs = acc.pop("attributes")
            host["access"].append(acc | ({"attributes": attrs} if attrs else {}))
        lock = locks.get(hid)
        if lock is not None:
            seq = lock["lock_seq"]
            host["lock"] = {
                "state": lock["state"],
                "unlocked_for": lock["unlocked_for"],
                "unlocked_by_text": lock["unlocked_by_text"],
                "unlocked_at": lock["unlocked_at_text"],
                "extra": lock["extra"],
                "extra_order": lock["extra_order"],
                "lock_seq": None if seq == 0 or source.get(seq) == "import" else position.get(seq),
            }
        rec = llm.get(hid)
        if rec is not None:
            host["llm"] = {
                "record_name": rec["record_name"],
                "sort_order": rec["sort_order"],
                "revision": rec["revision"],
                **{k: rec[k] for k in LLM_COLS if rec[k] is not None},
                "checklist": rec["checklist"],
                "layout": rec["layout"],
                **({"attributes": rec["attributes"]} if rec["attributes"] else {}),
            }
        out.append(host)
    return out


def _services(conn) -> list[dict]:
    out = []
    for s in _rows(
        conn,
        "SELECT s.name, s.kind, h.name AS host, s.namespace, s.argo_app, host(s.lb_ip) AS lb_ip, s.port,"
        " s.protocol, s.endpoint_url, s.repo_url, s.status, s.attributes, s.sources"
        " FROM service s LEFT JOIN host h ON h.id = s.host_id ORDER BY s.name",
    ):
        if s["repo_url"] is None:
            del s["repo_url"]
        out.append(s)
    return out


def _lock_exceptions(conn) -> list[dict]:
    lanes: dict[str, list[dict]] = {}
    for r in _rows(
        conn,
        "SELECT l.exception_id, l.lane, h.name AS host, l.keys FROM lock_exception_lane l"
        " JOIN host h ON h.id = l.host_id ORDER BY l.exception_id, l.lane, h.name",
    ):
        lanes.setdefault(r.pop("exception_id"), []).append(r)
    out = []
    for e in _rows(
        conn, "SELECT id, fields, field_order, sort_order FROM lock_exception ORDER BY sort_order, id"
    ):
        order = e["field_order"]

        def first_key(lane: dict, order: list = order) -> tuple:
            idx = [order.index(k) for k in lane["keys"] if k in order]
            return (min(idx) if idx else len(order), lane["lane"], lane["host"])

        out.append({**e, "lanes": sorted(lanes.get(e["id"], []), key=first_key)})
    return out


def export(conn) -> dict:
    """The whole inventory of CONN as a normalized msm-snapshot/2 document (read-only)."""
    audit, position, source = _audit(conn)
    doc = {
        "format": snapshot.FORMAT,
        "settings": _settings(conn),
        "artifact_texts": _artifact_texts(conn),
        "entity_types": _entity_types(conn),
        "groups": _groups(conn),
        "hosts": _hosts(conn, position, source),
        "services": _services(conn),
        "lock_exceptions": _lock_exceptions(conn),
        "lock_audit": audit,
    }
    return snapshot.normalize(doc)


def export_host(conn, host_id: int) -> dict | None:
    """PERF-1: the host HOST_ID exactly as it appears in export(conn)["hosts"] (same keys, order and values,
    lock_seq as the position of its lock_audit line in the whole journal), built from that host's rows only;
    None for an unknown id. The host routes answer with it instead of a whole-database export."""
    position: dict[int, int] = {}
    source: dict[int, str] = {}
    lock = conn.execute("SELECT lock_seq FROM host_lock WHERE host_id = %s", (host_id,)).fetchone()
    if lock is not None and lock[0]:
        row = conn.execute(
            "SELECT a.source, (SELECT count(*) FROM lock_audit b WHERE b.seq <= a.seq)"
            " FROM lock_audit a WHERE a.seq = %s",
            (lock[0],),
        ).fetchone()
        if row is not None:
            source[lock[0]], position[lock[0]] = row[0], row[1]
    hosts = _hosts(conn, position, source, host_id)
    if not hosts:
        return None
    return snapshot.normalize({"hosts": hosts})["hosts"][0]


# ------------------------------------------------------------------------------------------- import (T12)

SERVICE_COLS = ("namespace", "argo_app", "endpoint_url", "lb_ip", "port", "protocol", "repo_url", "status")
NIC_COLS = ("ifname", "ip", "mac", "kind", "dhcp", "reservation", "is_primary", "ord")
EMPTY_BEFORE_INITIAL = ("host", "host_lock", "lock_audit")


ACCESS_COLS = ("protocol", "port", "credential_ref", "sudo_secret_ref", "password_login")
LINK_COLS = ("kind", "target", "title")
EVENT_COLS = ("at_text", "kind", "action", "task", "source", "ord")
AUDIT_COLS = (*COLUMN_KEYS.values(), "host_id", "details", "key_order", "source", "natural_key")
# B7:s1 - the only columns the import may name, per table. Identifiers come from here (sql.Identifier), never
# from document keys; anything else raises ValueError before a statement is built.
INSERT_COLUMNS: dict[str, tuple[str, ...]] = {
    "artifact_text": ("artifact", "slot", "body"),
    "host_group": (
        "name",
        "description",
        "usage_rule",
        "hard_restriction",
        "sort_order",
        "ssh_comment",
        "ssh_blank_after_comment",
        "vault_heading",
        "vault_intro",
        "vault_columns",
        "attributes",
    ),
    "host": ("name", "entity_type", "group_id", *HOST_TEXT, "is_container_host", "attributes", "sources"),
    "host_alias": ("host_id", "alias", "ord"),
    "network_interface": ("host_id", *NIC_COLS, "attributes", "sources"),
    "access_method": ("host_id", "ord", *ACCESS_COLS, "attributes"),
    "ssh_host_option": ("host_id", "ord", "keyword", "value"),
    "artifact_entry": ("artifact", "host_id", "sort_order", "names", "comment_before"),
    "vault_row": ("host_id", "cells", "sort_order"),
    "doc_link": ("host_id", *LINK_COLS),
    "hardware": ("host_id", *HW_COLS, "attributes", "sources"),
    "os_info": ("host_id", *OS_COLS, "attributes", "sources"),
    "storage_volume": ("host_id", "ord", *STORAGE_COLS, "attributes", "sources"),
    "disk": ("host_id", "ord", *DISK_COLS, "attributes", "sources"),
    "llm_server": (
        "host_id",
        "record_name",
        "sort_order",
        "revision",
        *LLM_COLS,
        "checklist",
        "layout",
        "attributes",
    ),
    "event": ("host_id", *EVENT_COLS, "detail"),
    "service": ("name", "kind", "host_id", *SERVICE_COLS, "attributes", "sources"),
    "lock_exception": ("id", "fields", "field_order", "sort_order"),
    "lock_exception_lane": ("exception_id", "lane", "host_id", "keys"),
    "lock_audit": AUDIT_COLS,
}


class ImportRefused(Exception):
    """The import is refused; `status` is the HTTP status, `body` the JSON answer (never a value)."""

    def __init__(self, status: int, error: str, **extra) -> None:
        super().__init__(error)
        self.status = status
        self.body = {"error": error, **extra}


def _insert(conn, table: str, cols: dict, returning: str | None = None):
    """INSERT one row; dict values are jsonb, lists text[] (layout of llm_server: jsonb). TABLE and every
    column must be in INSERT_COLUMNS (B7:s1), else ValueError; identifiers are quoted with sql.Identifier."""
    allowed = INSERT_COLUMNS.get(table)
    if allowed is None:
        raise ValueError("table is not an import table")
    if any(k not in allowed for k in cols) or returning not in (None, "id", "seq"):
        raise ValueError("column is not in the import allow-list of the table")
    values = [
        Jsonb(v) if isinstance(v, dict) or (isinstance(v, list) and k == "layout") else v
        for k, v in cols.items()
    ]
    query = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
        sql.Identifier(table),
        sql.SQL(", ").join(map(sql.Identifier, cols)),
        sql.SQL(", ").join(sql.Placeholder() * len(cols)),
    )
    if returning:
        query = query + sql.SQL(" RETURNING {}").format(sql.Identifier(returning))
        return conn.execute(query, values).fetchone()[0]
    conn.execute(query, values)
    return None


def _host_rows(conn, h: dict, hid: int) -> None:
    for i, alias in enumerate(h["aliases"]):
        _insert(conn, "host_alias", {"host_id": hid, "alias": alias, "ord": i})
    # B7:s1 - every row is built from a fixed column tuple; server-set keys (host_id, ord) come last
    for nic in h["interfaces"]:
        cols = {k: nic[k] for k in NIC_COLS if k in nic}
        _insert(
            conn,
            "network_interface",
            {**cols, "attributes": nic["attributes"], "sources": nic["sources"], "host_id": hid},
        )
    for i, acc in enumerate(h["access"]):
        cols = {k: acc[k] for k in ACCESS_COLS if k in acc}
        _insert(
            conn,
            "access_method",
            {**cols, "attributes": acc.get("attributes") or {}, "host_id": hid, "ord": i},
        )
    for i, (kw, val) in enumerate(h["ssh_options"]):
        _insert(conn, "ssh_host_option", {"host_id": hid, "ord": i, "keyword": kw, "value": val})
    for art, entry in h["artifacts"].items():
        _insert(
            conn,
            "artifact_entry",
            {
                "artifact": art,
                "host_id": hid,
                "sort_order": entry["sort_order"] or 0,
                "names": entry["names"],
                "comment_before": entry["comment_before"],
            },
        )
    if h["vault_row"] is not None:
        row = h["vault_row"]
        _insert(
            conn, "vault_row", {"host_id": hid, "cells": row["cells"], "sort_order": row["sort_order"] or 0}
        )
    for link in h["doc_links"]:
        _insert(conn, "doc_link", {**{k: link.get(k) for k in LINK_COLS}, "host_id": hid})
    for table, key, cols in (("hardware", "hardware", HW_COLS), ("os_info", "os", OS_COLS)):
        fact = h[key]
        if fact is not None:
            vals = {k: fact[k] for k in cols if k in fact}
            _insert(
                conn,
                table,
                {"host_id": hid, **vals, "attributes": fact["attributes"], "sources": fact["sources"]},
            )
    for i, vol in enumerate(h["storage"]):
        vals = {k: vol[k] for k in STORAGE_COLS if k in vol}
        _insert(
            conn,
            "storage_volume",
            {
                "host_id": hid,
                "ord": vol.get("ord", i),
                **vals,
                "attributes": vol["attributes"],
                "sources": vol["sources"],
            },
        )
    for i, disk in enumerate(h["disks"]):
        vals = {k: disk[k] for k in DISK_COLS if k in disk}
        _insert(
            conn,
            "disk",
            {
                "host_id": hid,
                "ord": disk.get("ord", i),
                **vals,
                "attributes": disk["attributes"],
                "sources": disk["sources"],
            },
        )
    llm = h["llm"]
    if llm is not None:
        _insert(
            conn,
            "llm_server",
            {
                "host_id": hid,
                "record_name": llm["record_name"],
                "sort_order": llm.get("sort_order") or 0,
                "revision": llm["revision"] or 1,
                **{k: llm[k] for k in LLM_COLS if k in llm},
                "checklist": llm["checklist"],
                "layout": llm["layout"],
                "attributes": llm.get("attributes", {}),
            },
        )
    for e in h["events"]:
        cols = {k: e.get(k) for k in EVENT_COLS}
        _insert(
            conn,
            "event",
            {
                "host_id": hid,
                **{k: v for k, v in cols.items() if v is not None},
                "detail": e.get("detail", {}),
            },
        )


def _journal_line(conn, line: dict, key_order: list, source: str, nkey: str, host_id: int | None) -> int:
    cols = {col: line.get(key) for key, col in COLUMN_KEYS.items()}
    details = {k: v for k, v in line.items() if k not in COLUMN_KEYS}
    return _insert(
        conn,
        "lock_audit",
        {
            **cols,
            "host_id": host_id,
            "details": details,
            "key_order": key_order,
            "source": source,
            "natural_key": nkey,
        },
        "seq",
    )


def import_initial(conn, doc: dict, *, replace: bool = False, now: dt.datetime | None = None) -> dict:
    """Write the normalized, validated DOC (see module docstring); returns counts per kind."""
    seq_issues = [
        {"path": f"$.hosts[{i}].lock.lock_seq", "kind": "import", "reason": "lock_seq is set by the database"}
        for i, h in enumerate(doc["hosts"])
        if isinstance(h.get("lock"), dict) and h["lock"].get("lock_seq") is not None
    ]
    if seq_issues:  # B7:i2 - a journal position cannot be imported (only the files' state is)
        raise ImportRefused(422, "invalid-snapshot", issues=seq_issues)
    conn.execute("SELECT pg_advisory_xact_lock(hashtext('msm.import'))")
    switched = conn.execute("SELECT value FROM setting WHERE key = 'migration.switched' FOR SHARE").fetchone()
    if switched is None or switched[0] is not False:  # B7:i1 - every initial import, not only replace
        raise ImportRefused(
            409, "switched", detail="the initial import is refused once migration.switched is true"
        )
    if replace:
        conn.execute("SELECT msm_import_reset()")
    else:
        for table in EMPTY_BEFORE_INITIAL:
            if conn.execute(f"SELECT EXISTS (SELECT 1 FROM {table})").fetchone()[0]:  # noqa: S608
                raise ImportRefused(409, "not-empty", detail=f"{table} is not empty")
    db_settings = _settings(conn)
    for key, value in doc["settings"].items():
        if key in db_settings and db_settings[key] != value:
            raise ImportRefused(
                422, "settings", detail=f"{key} differs from the database (set by migrations)"
            )
    for t in doc["artifact_texts"]:
        _insert(
            conn,
            "artifact_text",
            {
                "artifact": t["artifact"],
                "slot": t["slot"],
                "body": t["body"].split("\n") if t["body"] else [],
            },
        )
    for et in doc["entity_types"]:
        conn.execute(
            "INSERT INTO entity_type (name, applies_to, description, required_facts, attributes)"
            " VALUES (%s, %s, %s, %s, %s) ON CONFLICT (name) DO NOTHING",
            (
                et["name"],
                et.get("applies_to"),
                et.get("description"),
                et.get("required_facts") or [],
                Jsonb(et.get("attributes") or {}),
            ),
        )
    group_ids = {}
    for g in doc["groups"]:
        vault = g["vault"] or {}
        group_ids[g["name"]] = _insert(
            conn,
            "host_group",
            {
                "name": g["name"],
                "description": g["description"],
                "usage_rule": g["usage_rule"],
                "hard_restriction": g["hard_restriction"],
                "sort_order": g["sort_order"] or 0,
                "ssh_comment": g["ssh_comment"],
                "ssh_blank_after_comment": g["ssh_blank_after_comment"],
                "vault_heading": vault.get("heading"),
                "vault_intro": vault.get("intro", []),
                "vault_columns": vault.get("columns", []),
                "attributes": g["attributes"],
            },
            "id",
        )
    host_ids: dict[str, int] = {}
    tokens: dict[str, int] = {}
    for h in doc["hosts"]:
        if h["group"] not in group_ids:
            raise ImportRefused(
                422,
                "invalid-snapshot",
                issues=[
                    {"path": f"$.hosts[{h['name']}].group", "kind": "reference", "reason": "unknown group"}
                ],
            )
        hid = _insert(
            conn,
            "host",
            {
                "name": h["name"],
                "entity_type": h["entity_type"],
                "group_id": group_ids[h["group"]],
                **{k: h[k] for k in HOST_TEXT},
                "is_container_host": h["is_container_host"],
                "attributes": h["attributes"],
                "sources": h["sources"],
            },
            "id",
        )
        host_ids[h["name"]] = tokens[h["name"]] = hid
        tokens.update(dict.fromkeys(h["aliases"], hid))
        _host_rows(conn, h, hid)
    for svc in doc["services"]:
        _insert(
            conn,
            "service",
            {
                "name": svc["name"],
                "kind": svc["kind"],
                "host_id": host_ids.get(svc["host"]) if svc.get("host") else None,
                **{k: svc.get(k) for k in SERVICE_COLS},
                "attributes": svc["attributes"],
                "sources": svc["sources"],
            },
        )
    for exc in doc["lock_exceptions"]:
        _insert(
            conn,
            "lock_exception",
            {
                "id": exc["id"],
                "fields": exc["fields"],
                "field_order": exc["field_order"],
                "sort_order": exc["sort_order"] or 0,
            },
        )
        for lane in exc["lanes"]:
            _insert(
                conn,
                "lock_exception_lane",
                {
                    "exception_id": exc["id"],
                    "lane": lane["lane"],
                    "host_id": host_ids[lane["host"]],
                    "keys": lane["keys"],
                },
            )
    last: dict[int, tuple[int, str]] = {}
    for a in doc["lock_audit"]:
        line = a["line"]
        hid = tokens.get(line["host"]) if isinstance(line.get("host"), str) else None
        seq = _journal_line(conn, line, a["key_order"], a["source"], a["natural_key"], hid)
        if hid is not None:
            last[hid] = (seq, line.get("action"), a["source"])
    added = 0
    defaulted = []
    stamp = (now or dt.datetime.now(dt.UTC)).strftime("%Y-%m-%dT%H:%M:%SZ")
    for h in doc["hosts"]:
        lock = h["lock"]
        if lock is None:  # B7:i2 - no registry state: the fail-safe default (lock.default_state), reported
            lock = {
                "state": "LOCKED",
                "unlocked_for": None,
                "unlocked_by_text": None,
                "unlocked_at": None,
                "extra": {},
                "extra_order": [],
            }
            defaulted.append(h["name"])
        hid = host_ids[h["name"]]
        seq = 0
        if lock["state"] != "LOCKED":
            prev = last.get(hid)
            if prev is not None and prev[1] == "unlock" and prev[2] == "import":
                seq = prev[0]
            else:
                line = {
                    "ts": stamp,
                    "action": "import",
                    "host": h["name"],
                    "by": "msm-import",
                    "state": lock["state"],
                }
                if lock["unlocked_for"] is not None:
                    line["task"] = lock["unlocked_for"]
                seq = _journal_line(conn, line, list(line), "import", natural_key(line, 1), hid)
                added += 1
        conn.execute(
            "SELECT msm_import_lock(%s, %s, %s, %s, %s, %s, %s, %s)",
            (
                hid,
                lock["state"],
                lock["unlocked_for"],
                lock["unlocked_by_text"],
                lock["unlocked_at"],
                Jsonb(lock["extra"]),
                lock["extra_order"],
                seq,
            ),
        )
    return {
        "groups": len(doc["groups"]),
        "hosts": len(doc["hosts"]),
        "services": len(doc["services"]),
        "lock_exceptions": len(doc["lock_exceptions"]),
        "lock_audit": len(doc["lock_audit"]),
        "import_audit_rows_added": added,
        "locked_by_default": sorted(defaulted),
    }


# ------------------------------------------------------------------------------------------- diff (T12)

IDENTITY = {
    "hosts": ("name",),
    "groups": ("name",),
    "services": ("name",),
    "entity_types": ("name",),
    "lock_exceptions": ("id",),
    "artifact_texts": ("artifact", "slot"),
    "lock_audit": ("natural_key",),
}


def _keyed(items: list, keys: tuple) -> dict | None:
    if not all(isinstance(i, dict) and all(k in i for k in keys) for i in items):
        return None
    out = {".".join(str(i[k]) for k in keys): i for i in items}
    return out if len(out) == len(items) else None


def _walk(old, new, path: str, out: list, identity: tuple | None = None) -> None:
    if isinstance(old, dict) and isinstance(new, dict):
        for k in sorted(set(old) | set(new), key=str):
            p = f"{path}.{k}"
            if k not in new:
                out.append({"path": p, "change": "removed"})
            elif k not in old:
                out.append({"path": p, "change": "added"})
            else:
                _walk(old[k], new[k], p, out, IDENTITY.get(k) if path == "$" else None)
        return
    if isinstance(old, list) and isinstance(new, list):
        ko = _keyed(old, identity) if identity else None
        kn = _keyed(new, identity) if identity else None
        if ko is not None and kn is not None:
            for k in sorted(set(ko) | set(kn)):
                p = f"{path}[{k}]"
                if k not in kn:
                    out.append({"path": p, "change": "removed"})
                elif k not in ko:
                    out.append({"path": p, "change": "added"})
                else:
                    _walk(ko[k], kn[k], p, out)
            return
        for i in range(max(len(old), len(new))):
            p = f"{path}[{i}]"
            if i >= len(new):
                out.append({"path": p, "change": "removed"})
            elif i >= len(old):
                out.append({"path": p, "change": "added"})
            else:
                _walk(old[i], new[i], p, out)
        return
    if old != new or type(old) is not type(new):
        out.append({"path": path, "change": "changed"})


def diff(old: dict, new: dict) -> list[dict]:
    """Structured drift from OLD (e.g. the database export) to NEW (e.g. a snapshot built from the files).
    An empty `entity_types` in NEW is not compared (no source file carries the catalogue, T24B-FFIX-1)."""
    if not new.get("entity_types"):
        old = {k: v for k, v in old.items() if k != "entity_types"}
        new = {k: v for k, v in new.items() if k != "entity_types"}
    out: list[dict] = []
    _walk(old, new, "$", out)
    return out
