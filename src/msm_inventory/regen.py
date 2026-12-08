"""Regeneration after a write (plan 1.8 c2-p2). Stdlib only.

after_write(ctx, removals=(), renames=None) is called once after every successful API write of a CLI command
(create/set/service/import/rename/delete/lock/ingest/survey-ingest). T31 provides this stub; T32 replaces the
body with `generate all --live` under allow_live_write. The stub never writes a file: it prints one notice to
stderr - `not regenerated (allow_live_write=false)` or, with live writes allowed, that the generator is not
wired yet.
"""

from __future__ import annotations

from collections.abc import Iterable, Mapping

__all__ = ["after_write"]


def after_write(ctx, removals: Iterable[str] = (), renames: Mapping[str, str] | None = None) -> None:  # noqa: ARG001
    if not ctx.config.allow_live_write:
        print("inventory: not regenerated (allow_live_write=false)", file=ctx.err)
        return
    print(
        "inventory: not regenerated (generate is not wired yet; run `inventory generate all`)", file=ctx.err
    )
