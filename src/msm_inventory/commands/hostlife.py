"""Host life-cycle commands (plan 1.7 rules 10 and 11, D11, A3, c2-e1, c2-e2, c3-a1; T59A, T59B).

    delete HOST [--force]

delete (rule 10): (1) `lock sync` must succeed, else exit 4 and nothing else happens; (2) the terms (name,
aliases and the former names of the host's rename events - B10:n1) are written to
<state_dir>/pending-purge.json (0600); (3) API DELETE /v1/hosts/HOST[?force=true]: 409 mentions (no --force)
-> the list on stdout (table, row, field, term separated by TABs), exit 3; any other refusal (relock-first,
reserved-name, unscrubbable-mentions) -> exit 3; in both cases pending-purge.json is removed again and
nothing changed; (4)-(7) locksync.complete_purge: audit.log purge under the flock + cursor reset, queued
relocks of the host dropped (notice without the name), generate all --live with allowed_removals = terms,
backups and cache purged, API + local mention scan = 0 -> pending-purge.json removed (exit 0). A failure
after (3) keeps the file; the next `lock sync` finishes steps 4-7 (exit 1 until then). The pre-switch copy
(config pre_switch_dir) is never touched: only the name-free notice `pre-switch copy retains mentions in <n>
files (docs/decommission.md)`. No message of this command prints a term after the host is gone; the mention
list of a refused delete does."""

from __future__ import annotations

import contextlib
import json
import os
import urllib.parse

from msm_inventory import atomic, locksync
from msm_inventory import client as api_client

__all__ = ["register"]

EXIT_OK, EXIT_ERROR, EXIT_REFUSED, EXIT_OFFLINE = 0, 1, 3, 4


def register(subparsers) -> None:
    p = subparsers.add_parser("delete", help="delete a host and every local trace of it (D11)")
    p.add_argument("host")
    p.add_argument("--force", action="store_true", help="delete although other records mention the host")
    p.set_defaults(func=cmd_delete)


def _q(name: str) -> str:
    return urllib.parse.quote(name, safe="")


def _sync_first(ctx) -> int:
    """Rule 10 step 1 / rule 11: `lock sync`; its report goes to stderr (stdout is this command's)."""
    out = ctx.out
    ctx.out = ctx.err
    try:
        return locksync.sync(ctx)
    except locksync.SyncError as exc:
        print(f"inventory: {exc}", file=ctx.err)
        return EXIT_ERROR
    finally:
        ctx.out = out


def host_terms(ctx, name: str) -> tuple[str, list[str]]:
    """(current name, terms): name, aliases and the former names of the host's own rename events."""
    host = ctx.client().get(f"/hosts/{_q(name)}")
    if not isinstance(host, dict) or not isinstance(host.get("name"), str):
        raise api_client.ApiError(0, "the API answer has no host")
    current = host["name"]
    terms = [current, *(a for a in host.get("aliases") or [] if isinstance(a, str))]
    for event in ctx.client().get("/events", {"host": current, "kind": "rename"}) or []:
        detail = event.get("detail") if isinstance(event, dict) else None
        if not isinstance(detail, dict):
            continue
        olds = [detail.get("old")]
        if isinstance(detail.get("aliases"), dict):
            olds += list(detail["aliases"])
        terms += [t for t in olds if isinstance(t, str) and t]
    return current, list(dict.fromkeys(terms))


def _pending_path(ctx) -> str:
    return os.path.join(ctx.config.state_dir, locksync.PENDING)


def _write_pending(ctx, terms: list[str]) -> None:
    os.makedirs(ctx.config.state_dir, mode=0o700, exist_ok=True)
    text = json.dumps({"terms": terms}, ensure_ascii=False) + "\n"
    atomic.write(
        _pending_path(ctx),
        text,
        state_dir=ctx.config.state_dir,
        artifact="pending",
        backup=False,
        new_mode=0o600,
    )
    os.chmod(_pending_path(ctx), 0o600)


def _drop_pending(ctx) -> None:
    with contextlib.suppress(FileNotFoundError):
        os.unlink(_pending_path(ctx))


def _refused(ctx, exc: api_client.ApiError) -> int:
    body = exc.body if isinstance(exc.body, dict) else {}
    if exc.error == "mentions":
        for m in body.get("mentions") or []:
            if isinstance(m, dict):
                ctx.print("\t".join(str(m.get(k, "")) for k in ("table", "row", "field", "term")))
        return ctx.fail(
            "delete refused: mentions - other records name the host (see the list; --force scrubs them)", 3
        )
    return ctx.fail(f"delete refused: {exc.error or exc.status}", EXIT_REFUSED)


def cmd_delete(ctx, args) -> int:
    if not ctx.config.state_dir:
        return ctx.fail("delete needs a state_dir in the config", 2)
    if _sync_first(ctx) != EXIT_OK:  # step 1
        return ctx.fail("delete: `lock sync` must succeed first (nothing deleted)", EXIT_OFFLINE)
    try:
        name, terms = host_terms(ctx, args.host)
    except api_client.ApiError as exc:
        if exc.status == 404:
            return ctx.fail("delete: host not found")
        raise
    _write_pending(ctx, terms)  # step 2
    try:  # step 3
        answer = ctx.client().request(
            "DELETE", f"/hosts/{_q(name)}", query={"force": "true"} if args.force else None
        )
    except api_client.ApiError as exc:
        _drop_pending(ctx)
        if exc.status in (404, 409):
            return _refused(ctx, exc) if exc.status == 409 else ctx.fail("delete: host not found")
        raise
    except api_client.Offline:
        # the request may have reached the API: keep pending-purge.json (rule 10, a failure after step 3)
        return ctx.fail("delete: the API did not answer; pending-purge.json kept, `lock sync` finishes it", 4)
    counts = (answer or {}).get("counts") if isinstance(answer, dict) else None
    summary = " ".join(f"{k}={v}" for k, v in sorted((counts or {}).items()))
    ctx.print(f"deleted ({summary})" if summary else "deleted")
    if locksync.complete_purge(ctx, terms):  # steps 4-7
        ctx.print("purge: completed")
        return EXIT_OK
    ctx.print("purge: incomplete")
    return ctx.fail(
        "delete: local purge incomplete; pending-purge.json kept, the next `lock sync` finishes it"
    )
