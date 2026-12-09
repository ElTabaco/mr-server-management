"""OpenAPI dump (plan 2.1 T15B, c2-a5): `python -m msm_api.dump_openapi [--out PATH | --check PATH]`.

The app is built with placeholder settings (random tokens) and a Database object that is never opened
(the OpenAPI document needs no connection); the document is written as JSON (indent 2, keys in FastAPI's
order) with a final newline, atomically. Default --out: docs/openapi.json of this repository (never a live
path).
--check PATH: exit 0 when PATH equals a fresh dump, else 1 with `stale` on stderr (tests/test_openapi.py runs
the same comparison on docs/openapi.json, so a route change without a re-dump fails the suite).
Exit 2 on a usage error.
"""

from __future__ import annotations

import argparse
import json
import secrets
import sys
from pathlib import Path

from msm_api import config
from msm_api import main as app_main
from msm_api.db import Database
from msm_inventory import atomic

__all__ = ["DEFAULT_OUT", "main", "render"]

DEFAULT_OUT = Path(__file__).resolve().parents[2] / "docs" / "openapi.json"


def render() -> str:
    settings = config.Settings(
        db_host="localhost",
        db_port=5432,
        db_name="msm",
        db_user="msm_app",
        db_password=None,
        rw_token=secrets.token_urlsafe(32),  # random placeholders: the dump serves no request
        ro_token=secrets.token_urlsafe(32),
    )
    app = app_main.create_app(settings, database=Database(kwargs=settings.conninfo_kwargs()))
    return json.dumps(app.openapi(), indent=2, ensure_ascii=False) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m msm_api.dump_openapi")
    group = parser.add_mutually_exclusive_group()
    group.add_argument("--out", help=f"write here (default {DEFAULT_OUT})")
    group.add_argument("--check", help="compare this file with a fresh dump (exit 1 when stale)")
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        return exc.code if isinstance(exc.code, int) else 2
    text = render()
    if args.check:
        try:
            current = Path(args.check).read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError):
            current = None
        if current != text:
            print("openapi: stale - run python -m msm_api.dump_openapi", file=sys.stderr)
            return 1
        return 0
    result = atomic.write(
        args.out or DEFAULT_OUT, text, state_dir=None, artifact="openapi", backup=False, new_mode=0o644
    )
    print(f"openapi: {result}")
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
