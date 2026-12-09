"""generate (plan 1.8 c2-p2, D2; T32):

    generate ssh-config|ssh-sudo|lock-registry|llm-registry|server-groups|all
             (--out-dir D | --live [--adopt] [--overwrite-hand-edits])

Exactly one of --out-dir / --live (else exit 2); --adopt and --overwrite-hand-edits only with --live (exit 2).
D must be an existing directory that holds no configured artifact (exit 2). --live without allow_live_write,
a state_dir or the config path of a selected artifact -> exit 3, nothing written. The snapshot comes from the
API only (offline -> exit 4: never generated from the cache). Rendering, hand-edit detection and
generated.json: msm_inventory.regen. Exit 0 / 1 (an artifact refused) / 97 (live-path guard).
"""

from __future__ import annotations

import os

from msm_inventory import regen

__all__ = ["register"]

EXIT_USAGE, EXIT_REFUSED = 2, 3


def register(subparsers) -> None:
    p = subparsers.add_parser("generate", help="regenerate local artifacts from the inventory")
    p.add_argument("artifact", choices=[*regen.CLI_NAMES, "all"])
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--out-dir", help="write the artifacts into this existing directory")
    mode.add_argument("--live", action="store_true", help="write the configured paths (allow_live_write)")
    p.add_argument(
        "--adopt", action="store_true", help="record the current files as generated first (--live)"
    )
    p.add_argument(
        "--overwrite-hand-edits", action="store_true", help="replace hand-edited artifacts (--live)"
    )
    p.set_defaults(func=cmd_generate)


def _configured_dirs(ctx) -> set[str]:
    out = set()
    for art in regen.ARTIFACTS:
        path = ctx.config.paths.get(art.path_key)
        if path:
            out.add(os.path.realpath(path if art.key == "lock_registry" else os.path.dirname(path)))
    return out


def cmd_generate(ctx, args) -> int:
    if not args.out_dir and not args.live:
        return ctx.fail("generate needs --out-dir DIR or --live", EXIT_USAGE)
    if args.out_dir and (args.adopt or args.overwrite_hand_edits):
        return ctx.fail("--adopt and --overwrite-hand-edits go with --live only", EXIT_USAGE)
    selected = list(regen.ARTIFACTS) if args.artifact == "all" else [regen.CLI_NAMES[args.artifact]]
    if args.out_dir:
        out_dir = os.path.abspath(args.out_dir)
        if not os.path.isdir(out_dir) or os.path.islink(out_dir):
            return ctx.fail("--out-dir must be an existing directory", EXIT_USAGE)
        if os.path.realpath(out_dir) in _configured_dirs(ctx):
            return ctx.fail(
                "--out-dir must not be the directory of a configured artifact (use --live)", EXIT_USAGE
            )
        return regen.generate(ctx, ctx.snapshot(), selected, out_dir=out_dir)
    problem = regen.live_problem(ctx, selected)
    if problem:
        return ctx.fail(problem, EXIT_REFUSED)
    snapshot = ctx.snapshot()
    try:
        return regen.generate(ctx, snapshot, selected, adopt=args.adopt, overwrite=args.overwrite_hand_edits)
    except regen.Refused as exc:
        return ctx.fail(str(exc))
