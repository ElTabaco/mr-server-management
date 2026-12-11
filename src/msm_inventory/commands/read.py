"""Read commands (plan 1.8): list hosts|groups|services|exceptions [--group G] [--json], get HOST,
export [--out FILE], mentions TERM.

list hosts: NAME GROUP STATE IP ENTITY_TYPE RAM DISK (P2-D8; RAM / DISK as in Server-Groups.md, msm_inventory.
sizes; '-' = unknown in the table, null in --json).

list / get / export read the snapshot (GET /v1/export) - offline they use the cache with a STALE notice
(exit 0); export --out refuses a STALE snapshot (exit 4) unless --allow-stale (B11:c2).
get takes a name or an alias; unknown -> exit 1. export --out writes atomically (never a live path).
mentions asks GET /v1/mentions (rw token; it needs the API, offline -> exit 4).
"""

from __future__ import annotations

import json

from msm_inventory import atomic, sizes

__all__ = ["register"]

KINDS = ("hosts", "groups", "services", "exceptions")


def register(subparsers) -> None:
    p = subparsers.add_parser("list", help="list hosts, groups, services or lock exceptions")
    p.add_argument("what", choices=KINDS)
    p.add_argument("--group", help="only entries of this group")
    p.add_argument("--json", action="store_true", help="JSON instead of a table")
    p.set_defaults(func=cmd_list)
    p = subparsers.add_parser("get", help="one host (name or alias) as JSON")
    p.add_argument("host")
    p.set_defaults(func=cmd_get)
    p = subparsers.add_parser("export", help="the whole inventory (msm-snapshot/2)")
    p.add_argument("--out", help="write to this file instead of stdout")
    p.add_argument("--allow-stale", action="store_true", help="--out may write the offline cache (STALE)")
    p.set_defaults(func=cmd_export)
    p = subparsers.add_parser("mentions", help="every record naming a host or a term (rw token)")
    p.add_argument("term")
    p.set_defaults(func=cmd_mentions)


def _ip(host: dict) -> str | None:
    with_ip = [n for n in host.get("interfaces") or [] if n.get("ip")]
    primary = [n for n in with_ip if n.get("is_primary")]
    return (primary or with_ip)[0]["ip"] if with_ip else None


def _rows(doc: dict, what: str, group: str | None) -> list[dict]:
    hosts = {h["name"]: h for h in doc.get("hosts") or []}
    if what == "hosts":
        rows = [
            {
                "name": h["name"],
                "group": h.get("group"),
                "state": (h.get("lock") or {}).get("state") or "LOCKED",
                "ip": _ip(h),
                "entity_type": h.get("entity_type"),
                "ram": sizes.format_ram((h.get("hardware") or {}).get("memory_mb")),  # P2-D8
                "disk": sizes.format_disks(h.get("disks")),
            }
            for h in hosts.values()
            if group is None or h.get("group") == group
        ]
        return sorted(rows, key=lambda r: r["name"])
    if what == "groups":
        rows = [
            {
                "name": g["name"],
                "description": g.get("description"),
                "hosts": sum(1 for h in hosts.values() if h.get("group") == g["name"]),
            }
            for g in doc.get("groups") or []
            if group is None or g["name"] == group
        ]
        return sorted(rows, key=lambda r: r["name"])
    if what == "services":
        rows = [
            {
                "name": s["name"],
                "kind": s.get("kind"),
                "host": s.get("host"),
                "endpoint": s.get("endpoint_url"),
            }
            for s in doc.get("services") or []
            if group is None or (hosts.get(s.get("host")) or {}).get("group") == group
        ]
        return sorted(rows, key=lambda r: r["name"])
    rows = []
    for e in doc.get("lock_exceptions") or []:
        lane_hosts = sorted({ln["host"] for ln in e.get("lanes") or []})
        if group is None or any((hosts.get(n) or {}).get("group") == group for n in lane_hosts):
            rows.append(
                {"id": e["id"], "hosts": lane_hosts, "purpose": (e.get("fields") or {}).get("purpose")}
            )
    return sorted(rows, key=lambda r: r["id"])


def _cell(value: object) -> str:
    if value is None:
        return "-"
    if isinstance(value, list):
        return ",".join(map(str, value)) or "-"
    return str(value)


def _table(rows: list[dict]) -> list[str]:
    if not rows:
        return []
    cols = list(rows[0])
    cells = [[_cell(r[c]) for c in cols] for r in rows]
    widths = [max(len(c.upper()), *(len(row[i]) for row in cells)) for i, c in enumerate(cols)]
    lines = ["  ".join(c.upper().ljust(w) for c, w in zip(cols, widths, strict=True)).rstrip()]
    lines += ["  ".join(v.ljust(w) for v, w in zip(row, widths, strict=True)).rstrip() for row in cells]
    return lines


def cmd_list(ctx, args) -> int:
    rows = _rows(ctx.snapshot(allow_stale=True), args.what, args.group)
    if args.json:
        ctx.print(json.dumps(rows, ensure_ascii=False, indent=2))
    else:
        for line in _table(rows):
            ctx.print(line)
    return 0


def cmd_get(ctx, args) -> int:
    doc = ctx.snapshot(allow_stale=True)
    host = next(
        (
            h
            for h in doc.get("hosts") or []
            if args.host == h["name"] or args.host in (h.get("aliases") or [])
        ),
        None,
    )
    if host is None:
        return ctx.fail("host not found (name or alias)")
    ctx.print(json.dumps(host, ensure_ascii=False, indent=2))
    return 0


def cmd_export(ctx, args) -> int:
    text = json.dumps(ctx.snapshot(allow_stale=True), ensure_ascii=False, indent=2) + "\n"
    if args.out is None:
        ctx.out.write(text)
        return 0
    if ctx.stale and not args.allow_stale:  # B11:c2: a file keeps no STALE notice
        return ctx.fail("offline: not writing a STALE snapshot to --out (add --allow-stale)", 4)
    status = atomic.write(args.out, text, state_dir=ctx.config.state_dir, artifact="export", backup=False)
    print(f"export: {status}", file=ctx.err)
    return 0


def cmd_mentions(ctx, args) -> int:
    ctx.print(json.dumps(ctx.client().get("/mentions", {"term": args.term}), ensure_ascii=False, indent=2))
    return 0
