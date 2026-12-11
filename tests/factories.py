"""Test factories (T05, c2-a5): create rows through ONE place that stamps `sources` for every fact.

Every later test creates fact rows (hardware, os_info, network_interface, storage_volume, service) with these
helpers, so the provenance trigger msm_require_sources (0001) never trips a test by accident.

`sources` key convention (plan 1.2): a column name for a column, `attributes.<key>` for an attribute key; the
value is `{kind, ref, at}` with kind in import|notes|survey|owner|api|derived.
"""

from __future__ import annotations

import contextlib
from collections.abc import Iterable, Iterator
from pathlib import Path

import psycopg
from psycopg import sql
from psycopg.types.json import Jsonb

from msm_api import migrate

MIGRATIONS = Path(__file__).resolve().parent.parent / "migrations"
AT = "2026-01-01T00:00:00Z"

CORE_TABLES = {
    "entity_type",
    "host_group",
    "host",
    "host_alias",
    "network_interface",
    "access_method",
    "ssh_host_option",
    "artifact_entry",
    "artifact_text",
    "vault_row",
    "doc_link",
    "hardware",
    "os_info",
    "storage_volume",
    "service",
    "event",
}
# Created by later migrations (0002+); listed so 0001's structure test stays true after them (c2-a5).
LATER_TABLES = {
    "setting",
    "host_lock",
    "lock_exception",
    "lock_exception_lane",
    "lock_audit",
    "llm_server",
    "backup_run",
    "schema_migrations",
    "disk",  # 0006 (P2-D8)
}
HOST_CHILD_TABLES = (
    "host_alias",
    "network_interface",
    "access_method",
    "ssh_host_option",
    "artifact_entry",
    "vault_row",
    "hardware",
    "os_info",
    "storage_volume",
    "event",
    "disk",
)
# Columns that are NOT facts (no source needed); mirrors the trigger arguments in 0001.
NON_FACT = {
    "hardware": {"host_id"},
    "os_info": {"host_id"},
    "network_interface": {"id", "host_id", "is_primary", "ord"},
    "storage_volume": {"id", "host_id", "ord"},
    "disk": {"id", "host_id", "ord"},  # 0006
    "service": {"id", "name", "kind", "host_id"},
}
_ALWAYS_META = {"created_at", "updated_at", "sources", "attributes"}


@contextlib.contextmanager
def migrated(dsn: str) -> Iterator[psycopg.Connection]:
    """Autocommit connection to DSN after applying every repo migration."""
    with psycopg.connect(dsn, autocommit=True) as conn:
        migrate.apply(conn, MIGRATIONS)
        yield conn


def source(kind: str = "import", ref: str = "test:factory", at: str = AT) -> dict:
    return {"kind": kind, "ref": ref, "at": at}


def stamp(keys: Iterable[str], kind: str = "import", ref: str = "test:factory", at: str = AT) -> dict:
    return {k: source(kind, ref, at) for k in keys}


def restamp(conn, table: str, row_key, keys: Iterable[str], **src) -> dict:
    """Current sources of the row (by id, or host_id for 1:1 tables) with KEYS stamped anew."""
    col = "host_id" if table in ("hardware", "os_info") else "id"
    current = conn.execute(
        sql.SQL("SELECT sources FROM {} WHERE {} = %s").format(sql.Identifier(table), sql.Identifier(col)),
        (row_key,),
    ).fetchone()[0]
    src.setdefault("ref", "test:restamp")
    return current | stamp(keys, **src)


def _insert(conn, table: str, cols: dict, returning: str | None = "id"):
    cols = {k: (Jsonb(v) if isinstance(v, dict) else v) for k, v in cols.items()}
    query = sql.SQL("INSERT INTO {} ({}) VALUES ({})").format(
        sql.Identifier(table),
        sql.SQL(", ").join(sql.Identifier(k) for k in cols),
        sql.SQL(", ").join(sql.Placeholder() * len(cols)),
    )
    if returning:
        query += sql.SQL(" RETURNING {}").format(sql.Identifier(returning))
        return conn.execute(query, list(cols.values())).fetchone()[0]
    conn.execute(query, list(cols.values()))
    return None


def _fact(conn, table: str, cols: dict, attributes: dict | None, sources: dict | None, returning="id"):
    attributes = attributes or {}
    stamped = stamp([k for k, v in cols.items() if v is not None and k not in NON_FACT[table] | _ALWAYS_META])
    stamped |= stamp(f"attributes.{k}" for k in attributes)
    cols = cols | {"attributes": attributes, "sources": stamped | (sources or {})}
    return _insert(conn, table, cols, returning)


# ---------------------------------------------------------------- non-fact rows


def group(conn, name: str = "cluster", **cols) -> int:
    existing = conn.execute("SELECT id FROM host_group WHERE name = %s", (name,)).fetchone()
    if existing:
        return existing[0]
    return _insert(conn, "host_group", {"name": name, "sort_order": cols.pop("sort_order", 10), **cols})


def host(conn, name: str, group_id: int | None = None, entity_type: str = "server", **cols) -> int:
    gid = group_id if group_id is not None else group(conn)
    return _insert(conn, "host", {"name": name, "entity_type": entity_type, "group_id": gid, **cols})


def alias(conn, host_id: int, name: str, ord: int = 0) -> int:  # noqa: A002
    return _insert(conn, "host_alias", {"host_id": host_id, "alias": name, "ord": ord})


def access(conn, host_id: int, **cols) -> int:
    return _insert(conn, "access_method", {"host_id": host_id, **cols})


def ssh_option(conn, host_id: int, keyword: str, value: str, ord: int | None = None) -> int:  # noqa: A002
    if ord is None:
        ord = conn.execute(  # noqa: A001
            "SELECT coalesce(max(ord), -1) + 1 FROM ssh_host_option WHERE host_id = %s", (host_id,)
        ).fetchone()[0]
    return _insert(
        conn, "ssh_host_option", {"host_id": host_id, "ord": ord, "keyword": keyword, "value": value}
    )


def artifact_entry(conn, host_id: int, artifact: str, names: list[str], sort_order: int = 10, **cols) -> None:
    _insert(
        conn,
        "artifact_entry",
        {"artifact": artifact, "host_id": host_id, "sort_order": sort_order, "names": names, **cols},
        returning=None,
    )


def event(conn, host_id: int | None, kind: str = "note", detail: dict | None = None, **cols) -> int:
    return _insert(conn, "event", {"host_id": host_id, "kind": kind, "detail": detail or {}, **cols})


# ---------------------------------------------------------------- fact rows (sources stamped)


def interface(conn, host_id: int, *, ifname: str = "eth0", attributes=None, sources=None, **facts) -> int:
    return _fact(
        conn, "network_interface", {"host_id": host_id, "ifname": ifname, **facts}, attributes, sources
    )


def hardware(conn, host_id: int, *, attributes=None, sources=None, **facts) -> int:
    return _fact(conn, "hardware", {"host_id": host_id, **facts}, attributes, sources, returning="host_id")


def os_info(conn, host_id: int, *, attributes=None, sources=None, **facts) -> int:
    return _fact(conn, "os_info", {"host_id": host_id, **facts}, attributes, sources, returning="host_id")


def storage(conn, host_id: int, *, attributes=None, sources=None, **facts) -> int:
    return _fact(conn, "storage_volume", {"host_id": host_id, **facts}, attributes, sources)


def disk(conn, host_id: int, *, attributes=None, sources=None, **facts) -> int:
    return _fact(conn, "disk", {"host_id": host_id, **facts}, attributes, sources)


def service(conn, name: str, *, kind: str = "k8s-app", attributes=None, sources=None, **facts) -> int:
    return _fact(conn, "service", {"name": name, "kind": kind, **facts}, attributes, sources)
