"""Test helper (T11): insert an msm-snapshot/2 document directly by SQL into a migrated database.

Independent of msm_api.snapshot_io (it is the oracle the export is tested against). Runs on the superuser
connection of tests/factories.migrated. Settings are not written (lock.* belongs to migrations).
Lock rows: a LOCKED state with lock_seq null -> lock_seq 0; an UNLOCKED state with lock_seq null points at the
last audit row of the host (the import rule: the state as recorded by the journal); a non-null lock_seq is the
1-based journal position of the audit row (as exported).
"""

from __future__ import annotations

from psycopg.types.json import Jsonb

from msm_inventory.parsers.lock_audit import COLUMN_KEYS

HW_COLS = ("vendor", "model", "cpu", "cpu_cores", "cpu_threads", "memory_mb", "gpu", "arch")
OS_COLS = ("os_name", "os_version", "kernel", "arch")
STORAGE_COLS = ("mount", "fs", "size_bytes", "export_rule", "purpose", "ord")
DISK_COLS = ("name", "model", "size_bytes", "kind", "transport", "rotational", "ord")  # P2-D8 (0006)
NIC_COLS = ("ifname", "ip", "mac", "kind", "dhcp", "reservation", "is_primary", "ord")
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
SERVICE_COLS = ("namespace", "argo_app", "endpoint_url", "lb_ip", "port", "protocol", "repo_url", "status")


def _insert(conn, table: str, cols: dict, returning: str | None = None):
    names = list(cols)
    values = [
        Jsonb(v) if isinstance(v, dict) or (isinstance(v, list) and table == "llm_server") else v
        for v in cols.values()
    ]
    sql = f"INSERT INTO {table} ({', '.join(names)}) VALUES ({', '.join(['%s'] * len(names))})"  # noqa: S608
    if returning:
        sql += f" RETURNING {returning}"
        return conn.execute(sql, values).fetchone()[0]
    conn.execute(sql, values)
    return None


def seed(conn, doc: dict) -> dict[str, int]:
    """Insert DOC; returns host name -> id."""
    for t in doc.get("artifact_texts", []):
        body = t["body"].split("\n") if t["body"] else []
        _insert(conn, "artifact_text", {"artifact": t["artifact"], "slot": t["slot"], "body": body})
    for et in doc.get("entity_types", []):
        conn.execute(
            "INSERT INTO entity_type (name, applies_to, description, required_facts, attributes)"
            " VALUES (%s, %s, %s, %s, %s) ON CONFLICT (name) DO NOTHING",
            (
                et["name"],
                et["applies_to"],
                et.get("description"),
                et.get("required_facts", []),
                Jsonb(et.get("attributes", {})),
            ),
        )
    group_ids = {}
    for g in doc.get("groups", []):
        vault = g.get("vault") or {}
        group_ids[g["name"]] = _insert(
            conn,
            "host_group",
            {
                "name": g["name"],
                "description": g.get("description"),
                "usage_rule": g.get("usage_rule"),
                "hard_restriction": g.get("hard_restriction"),
                "sort_order": g.get("sort_order") or 0,
                "ssh_comment": g.get("ssh_comment", []),
                "ssh_blank_after_comment": g.get("ssh_blank_after_comment", True),
                "vault_heading": vault.get("heading"),
                "vault_intro": vault.get("intro", []),
                "vault_columns": vault.get("columns", []),
                "attributes": g.get("attributes", {}),
            },
            "id",
        )
    host_ids: dict[str, int] = {}
    tokens: dict[str, int] = {}
    for h in doc.get("hosts", []):
        hid = _insert(
            conn,
            "host",
            {
                "name": h["name"],
                "entity_type": h["entity_type"],
                "group_id": group_ids[h["group"]],
                **{
                    k: h.get(k)
                    for k in ("device_hostname", "role", "purpose_restriction", "status", "notes_link")
                },
                "is_container_host": h.get("is_container_host", False),
                "attributes": h.get("attributes", {}),
                "sources": h.get("sources", {}),
            },
            "id",
        )
        host_ids[h["name"]] = tokens[h["name"]] = hid
        for i, alias in enumerate(h.get("aliases", [])):
            _insert(conn, "host_alias", {"host_id": hid, "alias": alias, "ord": i})
            tokens[alias] = hid
        for nic in h.get("interfaces", []):
            cols = {k: nic[k] for k in NIC_COLS if k in nic}
            _insert(
                conn,
                "network_interface",
                {
                    "host_id": hid,
                    **cols,
                    "attributes": nic.get("attributes", {}),
                    "sources": nic.get("sources", {}),
                },
            )
        for i, acc in enumerate(h.get("access", [])):
            _insert(conn, "access_method", {"host_id": hid, "ord": i, **acc})
        for i, (kw, val) in enumerate(h.get("ssh_options", [])):
            _insert(conn, "ssh_host_option", {"host_id": hid, "ord": i, "keyword": kw, "value": val})
        for art, entry in h.get("artifacts", {}).items():
            _insert(
                conn,
                "artifact_entry",
                {
                    "artifact": art,
                    "host_id": hid,
                    "sort_order": entry["sort_order"],
                    "names": entry["names"],
                    "comment_before": entry["comment_before"],
                },
            )
        if h.get("vault_row"):
            _insert(conn, "vault_row", {"host_id": hid, **h["vault_row"]})
        for link in h.get("doc_links", []):
            _insert(conn, "doc_link", {"host_id": hid, **link})
        for table, key, names in (("hardware", "hardware", HW_COLS), ("os_info", "os", OS_COLS)):
            fact = h.get(key)
            if fact:
                _insert(
                    conn,
                    table,
                    {
                        "host_id": hid,
                        **{k: fact[k] for k in names if k in fact},
                        "attributes": fact.get("attributes", {}),
                        "sources": fact.get("sources", {}),
                    },
                )
        for i, vol in enumerate(h.get("storage", [])):
            cols = {k: vol[k] for k in STORAGE_COLS if k in vol}
            _insert(
                conn,
                "storage_volume",
                {
                    "host_id": hid,
                    "ord": i,
                    **cols,
                    "attributes": vol.get("attributes", {}),
                    "sources": vol.get("sources", {}),
                },
            )
        for i, disk in enumerate(h.get("disks", [])):
            cols = {"ord": i} | {k: disk[k] for k in DISK_COLS if k in disk}
            _insert(
                conn,
                "disk",
                {
                    "host_id": hid,
                    **cols,
                    "attributes": disk.get("attributes", {}),
                    "sources": disk.get("sources", {}),
                },
            )
        llm = h.get("llm")
        if llm:
            _insert(
                conn,
                "llm_server",
                {
                    "host_id": hid,
                    "record_name": llm["record_name"],
                    "sort_order": llm.get("sort_order") or 0,
                    "revision": llm.get("revision") or 1,
                    **{k: llm[k] for k in LLM_COLS if k in llm},
                    "checklist": llm.get("checklist", {}),
                    "layout": llm.get("layout", []),
                    "attributes": llm.get("attributes", {}),
                },
            )
        for e in h.get("events", []):
            _insert(
                conn,
                "event",
                {
                    "host_id": hid,
                    **{k: e.get(k) for k in ("at_text", "kind", "action", "task", "source", "ord")},
                    "detail": e.get("detail", {}),
                },
            )
    for s in doc.get("services", []):
        _insert(
            conn,
            "service",
            {
                "name": s["name"],
                "kind": s["kind"],
                "host_id": host_ids.get(s["host"]) if s.get("host") else None,
                **{k: s.get(k) for k in SERVICE_COLS},
                "attributes": s.get("attributes", {}),
                "sources": s.get("sources", {}),
            },
        )
    for e in doc.get("lock_exceptions", []):
        _insert(
            conn,
            "lock_exception",
            {
                "id": e["id"],
                "fields": e["fields"],
                "field_order": e["field_order"],
                "sort_order": e.get("sort_order") or 0,
            },
        )
        for lane in e.get("lanes", []):
            _insert(
                conn,
                "lock_exception_lane",
                {
                    "exception_id": e["id"],
                    "lane": lane["lane"],
                    "host_id": host_ids[lane["host"]],
                    "keys": lane["keys"],
                },
            )
    seq_at: dict[int, int] = {}
    last_of_host: dict[int, int] = {}
    for pos, a in enumerate(sorted(doc.get("lock_audit", []), key=lambda a: a["seq"]), 1):
        line = a["line"]
        hid = tokens.get(line.get("host")) if isinstance(line.get("host"), str) else None
        cols = {col: line.get(key) for key, col in COLUMN_KEYS.items()}
        details = {k: v for k, v in line.items() if k not in COLUMN_KEYS}
        seq = _insert(
            conn,
            "lock_audit",
            {
                **cols,
                "host_id": hid,
                "details": details,
                "key_order": a["key_order"],
                "source": a["source"],
                "natural_key": a["natural_key"],
            },
            "seq",
        )
        seq_at[pos] = seq
        if hid is not None:
            last_of_host[hid] = seq
    for h in doc.get("hosts", []):
        lock = h.get("lock")
        if lock is None:
            continue
        hid = host_ids[h["name"]]
        if lock.get("lock_seq") is not None:
            lock_seq = seq_at[lock["lock_seq"]]
        elif lock["state"] == "LOCKED":
            lock_seq = 0
        else:
            lock_seq = last_of_host[hid]
        _insert(
            conn,
            "host_lock",
            {
                "host_id": hid,
                "state": lock["state"],
                "unlocked_for": lock.get("unlocked_for"),
                "unlocked_by_text": lock.get("unlocked_by_text"),
                "unlocked_at_text": lock.get("unlocked_at"),
                "extra": lock.get("extra", {}),
                "extra_order": lock.get("extra_order", []),
                "lock_seq": lock_seq,
            },
        )
    return host_ids
