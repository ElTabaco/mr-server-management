"""Mentions of a host or term (plan 1.6 Mentions, A3, p5): msm_find_mentions + lane links.

find(conn, term) -> [{table, row, field, kind, term, own, ...}]
- A term that is a host name or alias resolves to that host; its tokens are the name, every alias and every
  interface IP (in this order). Any other term (e.g. a bare IP) is its own single token.
- Every token goes through the database function msm_find_mentions (whole-token, case-insensitive; kinds
  structured | free_text | history). A row field found by several tokens is listed once per token (`term`),
  so a caller can tell name/alias mentions (rewritten by delete/rename) from IP mentions (listed only).
  `own` is true for the host's own rows (owner_host_id = the host).
- Lane links (lock-exception lanes): computed by msm_inventory.lanes - the single lane implementation, no lane
  rule in msm_api - over the current exception fields and every host's tokens; each lane linking the host is
  {table: "lock_exception_lane", row: "<exception>:<lane>", field: "keys", kind: "structured", term: <name>,
  own: false, exception, lane, keys}.
"""

from __future__ import annotations

from msm_inventory import lanes

__all__ = ["find", "host_tokens", "lane_links", "resolve"]


def resolve(conn, term: str) -> tuple[int, str] | None:
    """(host id, name) for a host name or alias, else None."""
    row = conn.execute(
        "SELECT id, name FROM host WHERE name = %s"
        " UNION ALL SELECT h.id, h.name FROM host_alias a JOIN host h ON h.id = a.host_id WHERE a.alias = %s",
        (term, term),
    ).fetchone()
    return (row[0], row[1]) if row else None


def host_tokens(conn) -> dict[str, list[str]]:
    """{name: [name, aliases..., ips...]} of every host (by name) - the HOSTS argument of lanes.lanes."""
    out: dict[str, list[str]] = {}
    for name, aliases, ips in conn.execute(
        "SELECT h.name,"
        " coalesce((SELECT array_agg(a.alias ORDER BY a.ord, a.alias) FROM host_alias a"
        " WHERE a.host_id = h.id), '{}'),"
        " coalesce((SELECT array_agg(host(n.ip) ORDER BY n.ord, n.id) FROM network_interface n"
        " WHERE n.host_id = h.id AND n.ip IS NOT NULL), '{}')"
        " FROM host h ORDER BY h.name"
    ):
        out[name] = [name, *aliases, *ips]
    return out


def lane_links(conn, hosts: dict[str, list[str]] | None = None) -> list[dict]:
    """[{exception, lane, host, keys}] for every exception, recomputed from its fields (exception order)."""
    hosts = host_tokens(conn) if hosts is None else hosts
    out = []
    for exc_id, fields, order in conn.execute(
        "SELECT id, fields, field_order FROM lock_exception ORDER BY sort_order, id"
    ):
        ordered = {k: fields[k] for k in order if k in fields} | {
            k: v for k, v in fields.items() if k not in order
        }
        out.extend({"exception": exc_id, **lane} for lane in lanes.lanes(ordered, hosts))
    return out


def find(conn, term: str) -> list[dict]:
    host = resolve(conn, term)
    hosts = host_tokens(conn)
    tokens = hosts[host[1]] if host else [term]
    out: list[dict] = []
    seen: set[tuple] = set()
    for token in dict.fromkeys(tokens):
        for tbl, row_ref, field, kind, owner in conn.execute(
            "SELECT tbl, row_ref, field, kind, owner_host_id FROM msm_find_mentions(%s) ORDER BY 1, 2, 3",
            (token,),
        ):
            if (tbl, row_ref, field, token) in seen:
                continue
            seen.add((tbl, row_ref, field, token))
            own = host is not None and owner == host[0]
            out.append(
                {"table": tbl, "row": row_ref, "field": field, "kind": kind, "term": token, "own": own}
            )
    if host is not None:
        for link in lane_links(conn, hosts):
            if link["host"] == host[1]:
                out.append(
                    {
                        "table": "lock_exception_lane",
                        "row": f"{link['exception']}:{link['lane']}",
                        "field": "keys",
                        "kind": "structured",
                        "term": host[1],
                        "own": False,
                        "exception": link["exception"],
                        "lane": link["lane"],
                        "keys": link["keys"],
                    }
                )
    return out
