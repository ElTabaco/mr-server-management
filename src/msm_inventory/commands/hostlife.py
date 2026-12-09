"""Host life-cycle commands (plan 1.7 rules 10 and 11, D11, A3, c2-e1, c2-e2, c3-a1; T59A, T59B).

    delete HOST [--force]
    rename OLD NEW [--alias A=B ...] [--secret-refs keep|rename]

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
list of a refused delete does.

rename (rule 11, c2-e1): (1) `lock sync` must succeed, else exit 4; (2) POST /v1/hosts/OLD/rename {new_name,
aliases {A: B}, secret_refs}: 409 relock-first / name-taken / reserved-name -> exit 3, 409
secret-refs-decision -> exit 2 (`--secret-refs keep|rename` required, the refs are listed), 404 -> exit 1,
422 -> exit 2; (3) generate all --live with renames {old: new} (registry floor rule 7); (4) follow-ups: the
API list plus every `### <old>` prose heading of the configured Server-Groups file with its line number. The
old-name audit.log lines stay (history, before the cursor)."""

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
    p = subparsers.add_parser("rename", help="rename a host (and aliases) everywhere (c2-e1)")
    p.add_argument("old")
    p.add_argument("new")
    p.add_argument("--alias", action="append", default=[], metavar="A=B", help="rename alias A to B")
    p.add_argument(
        "--secret-refs", choices=("keep", "rename"), help="keep or rename refs holding an old token"
    )
    p.set_defaults(func=cmd_rename)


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
    own = set(terms)
    for event in ctx.client().get("/events", {"host": current, "kind": "rename"}) or []:
        detail = event.get("detail") if isinstance(event, dict) else None
        if not isinstance(detail, dict):
            continue
        olds = [detail.get("old")]
        if isinstance(detail.get("aliases"), dict):
            olds += list(detail["aliases"])
        terms += [t for t in olds if isinstance(t, str) and t]
    return current, [t for t in dict.fromkeys(terms) if t in own or not _another_host(ctx, t, current)]


def _another_host(ctx, term: str, current: str) -> bool:
    """B14:h1: a former name that resolves to ANOTHER current host is that host's name, no purge term."""
    try:
        other = ctx.client().get(f"/hosts/{_q(term)}")
    except api_client.ApiError as exc:
        if exc.status == 404:
            return False
        raise
    return isinstance(other, dict) and other.get("name") != current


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


def _write_state(ctx, name: str, doc: dict) -> None:
    """A 0600 state file (B14:h2 pending-rename.json); nothing without a state_dir."""
    if not ctx.config.state_dir:
        return
    os.makedirs(ctx.config.state_dir, mode=0o700, exist_ok=True)
    path = os.path.join(ctx.config.state_dir, name)
    text = json.dumps(doc, ensure_ascii=False, sort_keys=True) + "\n"
    atomic.write(path, text, state_dir=ctx.config.state_dir, artifact="pending", backup=False, new_mode=0o600)
    os.chmod(path, 0o600)


def _drop_state(ctx, name: str) -> None:
    if ctx.config.state_dir:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(os.path.join(ctx.config.state_dir, name))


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
        if not 400 <= exc.status < 500:  # B14:h1: 5xx / no or unreadable answer - the delete may be committed
            return ctx.fail(
                f"delete: unclear API answer ({exc.status}); pending-purge.json kept, `lock sync` finishes it"
            )
        _drop_pending(ctx)  # a clear refusal: nothing was deleted
        if exc.status == 409:
            return _refused(ctx, exc)
        if exc.status == 404:
            return ctx.fail("delete: host not found")
        return ctx.fail(f"delete refused: {exc.error or exc.status}", EXIT_REFUSED)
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


def _alias_map(pairs: list[str]) -> dict[str, str] | None:
    out = {}
    for pair in pairs:
        old, sep, new = pair.partition("=")
        if not sep or not old or not new or old in out:
            return None
        out[old] = new
    return out


def _prose_headings(ctx, olds: list[str]) -> list[str]:
    path = ctx.config.paths.get("server_groups")
    if not path:
        return []
    try:
        with open(path, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except (OSError, UnicodeDecodeError):
        return ["Server-Groups file cannot be read: check its `### <old name>` headings by hand"]
    out = []
    for no, line in enumerate(lines, 1):
        words = line[4:].split() if line.startswith("### ") else []
        if words and words[0] in olds:
            out.append(f"Server-Groups line {no}: prose heading `{line}` still names the old host")
    return out


def cmd_rename(ctx, args) -> int:
    aliases = _alias_map(args.alias)
    if aliases is None:
        return ctx.fail("rename: --alias takes OLD=NEW (each old alias once)", 2)
    if _sync_first(ctx) != EXIT_OK:
        return ctx.fail("rename: `lock sync` must succeed first (nothing renamed)", EXIT_OFFLINE)
    body = {"new_name": args.new, "aliases": aliases}
    if args.secret_refs:
        body["secret_refs"] = args.secret_refs
    _write_state(ctx, locksync.PENDING_RENAME, {"old": args.old, "new": args.new, "aliases": aliases})
    try:
        answer = ctx.client().request("POST", f"/hosts/{_q(args.old)}/rename", body)
    except api_client.Offline:  # B14:h2: the rename may be committed - the next sync finishes it
        return ctx.fail(
            "rename: the API did not answer; pending-rename.json kept, `lock sync` finishes it", 4
        )
    except api_client.ApiError as exc:
        if not 400 <= exc.status < 500:
            return ctx.fail(
                f"rename: unclear API answer ({exc.status}); pending-rename.json kept, "
                "`lock sync` finishes it"
            )
        _drop_state(ctx, locksync.PENDING_RENAME)
        detail = exc.body if isinstance(exc.body, dict) else {}
        if exc.error == "secret-refs-decision":
            for ref in detail.get("refs") or []:
                ctx.print(f"secret ref: {ref}")
            return ctx.fail("rename: these secret refs hold an old token - pass --secret-refs keep|rename", 2)
        if exc.status == 404:
            return ctx.fail("rename: host not found")
        if exc.status == 409:
            return ctx.fail(f"rename refused: {exc.error or exc.status}", EXIT_REFUSED)
        if exc.status == 422:
            return ctx.fail(f"rename refused: {exc.error or 'invalid'} (check the names)", 2)
        raise
    renamed = answer.get("renamed") if isinstance(answer, dict) else None
    if not isinstance(answer, dict) or not isinstance(renamed or {}, dict):  # B14:h2: validate before use
        return ctx.fail(
            "rename: the API answer was not understood; pending-rename.json kept, `lock sync` finishes it"
        )
    renamed = renamed or {}
    old = renamed.get("old") if isinstance(renamed.get("old"), str) else args.old
    renames = {old: args.new, **{a: b for a, b in aliases.items() if a != b}}
    ctx.print(f"renamed {old} -> {args.new}")
    code = regen_after(ctx, renames)
    if code == EXIT_OK:
        _drop_state(ctx, locksync.PENDING_RENAME)
    for item in (answer or {}).get("followups") or [] if isinstance(answer, dict) else []:
        ctx.print("followup: " + json.dumps(item, ensure_ascii=False, sort_keys=True))
    for line in _prose_headings(ctx, list(renames)):
        ctx.print(f"followup: {line}")
    return code


def regen_after(ctx, renames: dict[str, str]) -> int:
    from msm_inventory import regen

    return EXIT_ERROR if regen.after_write(ctx, renames=renames) else EXIT_OK
