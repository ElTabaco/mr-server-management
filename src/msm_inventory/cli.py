"""`inventory` CLI dispatcher (plan 1.8). Stdlib only.

Every module of the command packages (default: msm_inventory.commands; a module whose name starts with "_"
is skipped) is imported and its register(subparsers) called; a command sets `func(ctx, args) -> exit code`.
Exit codes: 0 ok, 1 drift/gaps/error/hand-edit, 2 usage/config, 3 refused/locked/mentions, 4 offline,
97 live-path guard. Context gives the commands the config, a lazily built API client (URL and token resolved
only when a command talks to the API) and snapshot(allow_stale=False) (GET /v1/export). Only a command that
opts in (allow_stale=True: the read commands) gets the offline cache, announced with STALE on stderr and
ctx.stale = True; every other caller (generate, lock, sync, ...) gets exit 4 offline (B11:c2). A failed cache
save is a warning, never a failed read.
Error mapping of main(): ConfigError 2, Offline 4, ApiError 1, LiveWriteBlocked 97, AtomicWriteError / OSError
1; any other exception 1 with only its type printed (never its text: it may carry a token, B11:c1/c3).
"""

from __future__ import annotations

import argparse
import importlib
import os
import pkgutil
import sys
from collections.abc import Iterable, Mapping, Sequence

from msm_inventory import atomic, config, offline, safety
from msm_inventory import client as api_client

__all__ = ["EXIT_ERROR", "EXIT_OFFLINE", "EXIT_OK", "EXIT_REFUSED", "EXIT_USAGE", "Context", "build_parser"]
__all__ += ["command_names", "main"]

EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED, EXIT_OFFLINE = 0, 1, 2, 3, 4
EXIT_LIVE = safety.EXIT_CODE  # 97
DEFAULT_PACKAGES = ("msm_inventory.commands",)


class OfflineNoCache(Exception):  # noqa: N818
    """Offline and nothing cached (exit 4)."""


class Context:
    def __init__(self, cfg: config.Config, environ: Mapping[str, str], out=None, err=None) -> None:
        self.config, self.environ = cfg, environ
        self.out = out or sys.stdout
        self.err = err or sys.stderr
        self._client: api_client.Client | None = None
        self.stale = False

    def client(self) -> api_client.Client:
        if self._client is None:
            url = config.api_url(self.config, self.environ)
            token = config.api_token(self.config, self.environ)
            self._client = api_client.Client(url, token)
        return self._client

    def snapshot(self, *, allow_stale: bool = False) -> dict:
        """The inventory (GET /v1/export); on success it refreshes the cache. Offline: with allow_stale the
        cache (STALE notice, self.stale = True), else Offline (exit 4) - a write or generate path never
        works on old data (B11:c2)."""
        c = self.client()
        try:
            doc = c.get("/export")
        except api_client.Offline:
            if not allow_stale:
                raise
            cached = offline.load(self.config.state_dir)
            if cached is None:
                raise OfflineNoCache from None
            print(offline.stale_notice(cached[1]), file=self.err)
            self.stale = True
            return cached[0]
        self.stale = False
        if self.config.state_dir and isinstance(doc, dict):
            try:
                offline.save(self.config.state_dir, doc)
            except (OSError, atomic.AtomicWriteError) as exc:
                if isinstance(exc, safety.LiveWriteBlocked):
                    raise
                print(f"inventory: warning: offline cache not saved ({type(exc).__name__})", file=self.err)
        return doc

    def print(self, text: str = "") -> None:
        print(text, file=self.out)

    def fail(self, message: str, code: int = EXIT_ERROR) -> int:
        print(f"inventory: {message}", file=self.err)
        return code


def _modules(packages: Iterable[str]):
    """Every command module; B11:c6: a module that fails to import or has no register() is reported (the
    exception TYPE only) and skipped, so the other commands - `lock relock` above all - keep working."""
    for name in packages:
        pkg = importlib.import_module(name)
        for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
            if info.name.startswith("_"):
                continue
            try:
                module = importlib.import_module(f"{name}.{info.name}")
            except Exception as exc:  # noqa: BLE001 - reported below, never fatal
                print(
                    f"inventory: warning: command module {info.name} not loaded ({type(exc).__name__})",
                    file=sys.stderr,
                )
                continue
            if not callable(getattr(module, "register", None)):
                print(f"inventory: warning: command module {info.name} has no register()", file=sys.stderr)
                continue
            yield module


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
    except safety.LiveWriteBlocked:
        print("inventory: refused: the live-path guard blocked a write (exit 97)", file=err)
        return EXIT_LIVE
    except atomic.AtomicWriteError as exc:
        print(f"inventory: write refused: {exc}", file=err)
        return EXIT_ERROR
    except OSError as exc:
        print(f"inventory: I/O error ({type(exc).__name__})", file=err)
        return EXIT_ERROR
    except Exception as exc:  # noqa: BLE001 - last resort: the type only, never the text (B11:c1)
        print(f"inventory: unexpected error ({type(exc).__name__})", file=err)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
