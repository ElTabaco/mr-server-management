"""inventory gaps [--host H] [--json] (plan 1.9; T36): the gap report (msm_inventory.gaps) of the snapshot
(GET /v1/export; offline the cache with STALE). Exit 1 while gaps exist (or the host is unknown), 0 without.
--json prints {"gaps": [...], "count": n} - the body of GET /v1/gaps.
"""

from __future__ import annotations

import json

from msm_inventory import gaps as gap_report

__all__ = ["register"]


def register(subparsers) -> None:
    p = subparsers.add_parser("gaps", help="missing required facts and values without a source (exit 1)")
    p.add_argument("--host", help="only this host")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_gaps)


def cmd_gaps(ctx, args) -> int:
    doc = ctx.snapshot()
    if args.host is not None and args.host not in {h["name"] for h in doc.get("hosts") or []}:
        return ctx.fail("unknown host")
    found = gap_report.compute(doc, args.host)
    if args.json:
        ctx.print(json.dumps({"gaps": found, "count": len(found)}, ensure_ascii=False))
    elif not found:
        ctx.print("no gaps")
    else:
        for g in found:
            ctx.print(f"{g['host']}  {g['gap']}  {g['fact']}")
        ctx.print(f"{len(found)} gap(s)")
    return 1 if found else 0
