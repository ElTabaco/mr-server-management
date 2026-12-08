"""Snapshot <-> database (plan 1.4, 1.6). export(conn) reads the whole inventory as msm-snapshot/2.

Export rules (the inverse of the import, T12):
- Optional values are omitted where the snapshot form has no slot for them: interface `dhcp`/`reservation`,
  service `repo_url`, fact columns of hardware/os/storage and LLM columns are emitted only when not NULL;
  `attributes` of access rows and LLM records only when not empty.
- `entity_types` is the catalogue of the database (migration seed + owner additions; T24B-FFIX-1).
- `lock_audit[].seq` is the 1-based position in the journal (ordered by the DB seq); `lock.lock_seq` is null
  when the state was never changed in the database (lock_seq 0) or was set by the import (the audit row at
  lock_seq has source `import`), else the journal position of that row.
- `lock_audit[].line` is rebuilt in `key_order` from the columns (parsers.lock_audit.COLUMN_KEYS) and details.
The result is normalized (snapshot.normalize).
"""

from __future__ import annotations

from msm_inventory import snapshot
from msm_inventory.parsers.lock_audit import COLUMN_KEYS

__all__ = ["export"]

HW_COLS = ("vendor", "model", "cpu", "cpu_cores", "memory_mb", "gpu", "arch")
OS_COLS = ("os_name", "os_version", "kernel", "arch")
STORAGE_COLS = ("mount", "fs", "size_bytes", "export_rule", "purpose")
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


def _hosts(conn, position: dict[int, int], source: dict[int, str]) -> list[dict]:
    aliases = _by_host(_rows(conn, "SELECT host_id, alias FROM host_alias ORDER BY host_id, ord, alias"))
    nics = _by_host(
        _rows(
            conn,
            "SELECT host_id, ifname, host(ip) AS ip, mac::text AS mac, kind, dhcp, reservation, is_primary,"
            " ord, attributes, sources FROM network_interface ORDER BY host_id, ord, id",
        )
    )
    access = _by_host(
        _rows(
            conn,
            "SELECT host_id, protocol, port, credential_ref, sudo_secret_ref, password_login, attributes"
            " FROM access_method ORDER BY host_id, ord, id",
        )
    )
    options = _by_host(
        _rows(conn, "SELECT host_id, keyword, value FROM ssh_host_option ORDER BY host_id, ord")
    )
    artifacts = _by_host(
        _rows(conn, "SELECT host_id, artifact, sort_order, names, comment_before FROM artifact_entry")
    )
    vault = {r.pop("host_id"): r for r in _rows(conn, "SELECT host_id, cells, sort_order FROM vault_row")}
    links = _by_host(
        _rows(conn, "SELECT host_id, kind, target, title FROM doc_link WHERE host_id IS NOT NULL ORDER BY id")
    )
    hardware = {r["host_id"]: r for r in _rows(conn, "SELECT * FROM hardware")}
    os_info = {r["host_id"]: r for r in _rows(conn, "SELECT * FROM os_info")}
    storage = _by_host(_rows(conn, "SELECT * FROM storage_volume ORDER BY host_id, ord, id"))
    llm = {r["host_id"]: r for r in _rows(conn, "SELECT * FROM llm_server")}
    events = _by_host(
        _rows(
            conn,
            "SELECT host_id, kind, ord, detail, at_text, action, task, source FROM event"
            " WHERE host_id IS NOT NULL ORDER BY host_id, ord, id",
        )
    )
    locks = {r["host_id"]: r for r in _rows(conn, "SELECT * FROM host_lock")}
    out = []
    for h in _rows(
        conn,
        "SELECT h.*, g.name AS group_name FROM host h JOIN host_group g ON g.id = h.group_id ORDER BY h.name",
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
