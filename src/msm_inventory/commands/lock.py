"""lock commands (plan 1.7, 1.8; T33A):

    lock status
    lock unlock HOST --task T --authorization TEXT
    lock relock HOST [--reason R] | lock relock --all [--reason R]
    lock sync                         (T33B: purge, queue replay, audit push, DB-only relock, regeneration)
    lock audit-reconcile [--apply]    (T33B)

Semantics and exit codes: msm_inventory.lockops (unlock offline -> 4; relock always works locally, offline ->
0 + QUEUED). A missing paths.lock_dir (or state_dir for the queue) is a config error (exit 2).
"""

from __future__ import annotations

from msm_inventory import lockops, locksync

__all__ = ["register"]

EXIT_USAGE = 2


def register(subparsers) -> None:
    p = subparsers.add_parser("lock", help="server-lock state: status, unlock, relock")
    sub = p.add_subparsers(dest="lock_action", required=True)
    q = sub.add_parser("status", help="local and database lock state per host")
    q.set_defaults(func=cmd_status)
    q = sub.add_parser("unlock", help="unlock a host for a task (needs the API)")
    q.add_argument("host")
    q.add_argument("--task", required=True)
    q.add_argument("--authorization", required=True, help="the owner's authorization, verbatim")
    q.set_defaults(func=cmd_unlock)
    q = sub.add_parser("relock", help="relock a host or every host (works offline)")
    q.add_argument("host", nargs="?")
    q.add_argument("--all", action="store_true", help="relock every UNLOCKED host")
    q.add_argument("--reason")
    q.set_defaults(func=cmd_relock)
    q = sub.add_parser("sync", help="finish a purge, replay queued relocks, push audit lines, regenerate")
    q.set_defaults(func=cmd_sync)
    q = sub.add_parser("audit-reconcile", help="push local audit lines the database lacks, reset the cursor")
    q.add_argument("--apply", action="store_true", help="push and move the cursor (default: report only)")
    q.set_defaults(func=cmd_reconcile)


def _run(ctx, fn) -> int:
    try:
        return fn()
    except (lockops.LockError, locksync.SyncError) as exc:
        code = EXIT_USAGE if "config" in str(exc) else 1
        return ctx.fail(str(exc), code)


def cmd_status(ctx, args) -> int:  # noqa: ARG001
    return _run(ctx, lambda: lockops.status(ctx))


def cmd_unlock(ctx, args) -> int:
    return _run(ctx, lambda: lockops.unlock(ctx, args.host, args.task, args.authorization))


def cmd_relock(ctx, args) -> int:
    if not args.host and not args.all:  # B14:k1: HOST --all is --all, as in the core
        return ctx.fail("relock needs a HOST or --all", EXIT_USAGE)
    return _run(ctx, lambda: lockops.relock(ctx, None if args.all else args.host, reason=args.reason))


def cmd_sync(ctx, args) -> int:  # noqa: ARG001
    return _run(ctx, lambda: locksync.sync(ctx))


def cmd_reconcile(ctx, args) -> int:
    return _run(ctx, lambda: locksync.audit_reconcile(ctx, args.apply))
