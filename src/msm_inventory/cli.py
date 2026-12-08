"""`inventory` CLI dispatcher (plan 1.8). Stdlib only.

Every module of the command packages (default: msm_inventory.commands; a module whose name starts with "_"
is skipped) is imported and its register(subparsers) called; a command sets `func(ctx, args) -> exit code`.
Exit codes: 0 ok, 1 drift/gaps/error/hand-edit, 2 usage/config, 3 refused/locked/mentions, 4 offline,
97 live-path guard. Context gives the commands the config, a lazily built API client (URL and token resolved
only when a command talks to the API) and snapshot() (GET /v1/export; offline -> the cache with STALE).
"""

from __future__ import annotations

import argparse
import importlib
import os
import pkgutil
import sys
from collections.abc import Iterable, Mapping, Sequence

from msm_inventory import client as api_client
from msm_inventory import config, offline

__all__ = ["EXIT_ERROR", "EXIT_OFFLINE", "EXIT_OK", "EXIT_REFUSED", "EXIT_USAGE", "Context", "build_parser"]
__all__ += ["command_names", "main"]

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED, EXIT_OFFLINE = 0, 1, 2, 3, 4
DEFAULT_PACKAGES = ("msm_inventory.commands",)


class OfflineNoCache(Exception):  # noqa: N818
    """Offline and nothing cached (exit 4)."""


class Context:
    def __init__(self, cfg: config.Config, environ: Mapping[str, str], out=None, err=None) -> None:
        self.config, self.environ = cfg, environ
        self.out = out or sys.stdout
        self.err = err or sys.stderr
        self._client: api_client.Client | None = None

    def client(self) -> api_client.Client:
        if self._client is None:
            url = config.api_url(self.config, self.environ)
            token = config.api_token(self.config, self.environ)
            self._client = api_client.Client(url, token)
        return self._client

    def snapshot(self) -> dict:
        """The inventory (GET /v1/export); on success it refreshes the cache, offline it is read from it."""
        c = self.client()
        try:
            doc = c.get("/export")
        except api_client.Offline:
            cached = offline.load(self.config.state_dir)
            if cached is None:
                raise OfflineNoCache from None
            print(offline.stale_notice(cached[1]), file=self.err)
            return cached[0]
        if self.config.state_dir and isinstance(doc, dict):
            offline.save(self.config.state_dir, doc)
        return doc

    def print(self, text: str = "") -> None:
        print(text, file=self.out)

    def fail(self, message: str, code: int = EXIT_ERROR) -> int:
        print(f"inventory: {message}", file=self.err)
        return code


def _modules(packages: Iterable[str]):
    for name in packages:
        pkg = importlib.import_module(name)
        for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
            if not info.name.startswith("_"):
                yield importlib.import_module(f"{name}.{info.name}")


def build_parser(packages: Iterable[str] = DEFAULT_PACKAGES) -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="inventory", description="Hermes server inventory CLI")
    sub = parser.add_subparsers(dest="command", required=True, metavar="COMMAND")
    for module in _modules(packages):
        module.register(sub)
    return parser


def command_names(packages: Iterable[str] = DEFAULT_PACKAGES) -> list[str]:
    parser = build_parser(packages)
    action = next(a for a in parser._actions if isinstance(a, argparse._SubParsersAction))  # noqa: SLF001
    return list(action.choices)


def main(
    argv: Sequence[str] | None = None,
    *,
    packages: Iterable[str] = DEFAULT_PACKAGES,
    environ: Mapping[str, str] | None = None,
    out=None,
    err=None,
) -> int:
    environ = os.environ if environ is None else environ
    err = err or sys.stderr
    parser = build_parser(packages)
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:  # argparse: usage error 2, --help 0
        return exc.code if isinstance(exc.code, int) else EXIT_USAGE
    try:
        ctx = Context(config.load(environ), environ, out, err)
        return int(args.func(ctx, args))
    except config.ConfigError as exc:
        print(f"inventory: {exc}", file=err)
        return EXIT_USAGE
    except (api_client.Offline, OfflineNoCache):
        print("inventory: offline: the API is unreachable and nothing usable is cached", file=err)
        return EXIT_OFFLINE
    except api_client.ApiError as exc:
        print(f"inventory: API error: {exc}", file=err)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
