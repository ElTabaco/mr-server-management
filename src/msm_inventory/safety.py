"""Live-file guard (plan 1.10, e3/e7/c2-e3/c3-e1). Stdlib only.

- LIVE paths: the files of plan 0 + the prefixes below + entries of env MSM_EXTRA_LIVE_PATHS (test-only
  extension; the list never shrinks).
- is_blocked(path, flags, forbid_live): the ONE pure decision (string logic only; nothing is opened or
  stat'ed).
  Normal mode blocks writes to live paths. Forbid mode (tests) blocks ANY open of a live path, except reads of
  /opt/data/bin/** and of the live server-lock registry.yaml (so the live server-lock and the SSH Match-exec
  guard keep working even if the guard env leaks, c3-e1); the secret store and any hermes_secrets.py stay
  blocked for reads too.
- install_test_guard(forbid_live): sys.addaudithook that raises LiveWriteBlocked (CLI exit 97) on open/os.open
  and on rename/replace (args[0] AND args[1]), remove, rmdir, mkdir, chmod, chown, truncate, symlink, link and
  shutil copyfile/copytree/rmtree/move touching a live path. Audit hooks cannot be removed: only tests
  install it.
"""

from __future__ import annotations

import os
import sys
import threading
from collections.abc import Mapping
from dataclasses import dataclass
from functools import lru_cache

__all__ = [
    "EXIT_CODE",
    "LIVE_FILES",
    "LIVE_PREFIXES",
    "READ",
    "WRITE",
    "LiveWriteBlocked",
    "Rules",
    "check_write_target",
    "forbid_mode",
    "guard_installed",
    "install_test_guard",
    "is_blocked",
    "is_live",
]

EXIT_CODE = 97
READ = os.O_RDONLY
WRITE = os.O_WRONLY | os.O_CREAT
_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND

LIVE_FILES = (
    "/opt/hermes-secrets/ssh/config",
    "/opt/data/bin/ssh-sudo",
    "/opt/data/bin/server-lock",
    "/opt/data/server-lock/registry.yaml",
    "/opt/data/server-lock/audit.log",
    "/opt/data/server-lock/.lock",
    "/opt/data/projects/local-llm-optimization/registry/servers.yaml",
    "/obsidian-vault/Projects/Server-Groups.md",
    "/opt/data/skills/mlops/server-godfather/scripts/server-registry.py",
    "/opt/data/.env",
)
LIVE_PREFIXES = (
    "/opt/hermes-secrets",
    "/opt/data/bin",
    "/opt/data/server-lock",
    "/opt/data/skills/mlops/server-godfather",
)
READ_OK_PREFIXES = ("/opt/data/bin",)
READ_OK_FILES = ("/opt/data/server-lock/registry.yaml",)
SECRET_BASENAME = "hermes_secrets.py"  # noqa: S105 - a file name, not a secret


class LiveWriteBlocked(PermissionError):
    """A live path was touched where it must not be. The CLI maps it to exit 97."""

    exit_code = EXIT_CODE

    def __init__(self, path: str, what: str):
        super().__init__(f"live-path guard: {what} refused for {path}")
        self.path = path


@dataclass(frozen=True)
class Rules:
    live_files: tuple[str, ...] = LIVE_FILES
    live_prefixes: tuple[str, ...] = LIVE_PREFIXES
    read_ok_prefixes: tuple[str, ...] = READ_OK_PREFIXES
    read_ok_files: tuple[str, ...] = READ_OK_FILES


BASE_RULES = Rules()


def _norm(path: str) -> str:
    return (
        os.path.normpath(os.path.join(os.getcwd(), path))
        if not os.path.isabs(path)
        else os.path.normpath(path)
    )


def _under(path: str, prefix: str) -> bool:
    return path == prefix or path.startswith(prefix.rstrip("/") + "/")


def _extra(env: Mapping[str, str] | None) -> tuple[str, ...]:
    raw = (os.environ if env is None else env).get("MSM_EXTRA_LIVE_PATHS", "")
    return tuple(_norm(p) for p in raw.split(os.pathsep) if p.strip())


def is_live(path: str, env: Mapping[str, str] | None = None, rules: Rules = BASE_RULES) -> bool:
    p = _norm(path)
    return (
        p in rules.live_files
        or any(_under(p, pre) for pre in rules.live_prefixes)
        or any(_under(p, e) for e in _extra(env))
    )


def _is_write(flags: int | str | None, mode: str | None = None) -> bool:
    if isinstance(flags, str):
        mode, flags = flags, None
    if mode and any(c in mode for c in "wax+"):
        return True
    return isinstance(flags, int) and bool(flags & _WRITE_FLAGS)


def is_blocked(
    path: str,
    flags: int | str | None,
    forbid_live: bool,
    *,
    env: Mapping[str, str] | None = None,
    rules: Rules = BASE_RULES,
    mode: str | None = None,
) -> bool:
    """Pure decision: would opening PATH with FLAGS (os flags or an open() mode) be refused?"""
    p = _norm(path)
    write = _is_write(flags, mode)
    if forbid_live and os.path.basename(p) == SECRET_BASENAME:
        return True
    if not is_live(p, env, rules):
        return False
    if write or not forbid_live:
        return write
    if any(_under(p, e) for e in _extra(env)):
        return True
    readable = p in rules.read_ok_files or any(_under(p, pre) for pre in rules.read_ok_prefixes)
    return not readable


@lru_cache(maxsize=1)
def resolved_rules() -> Rules:
    """BASE_RULES plus the realpath of every entry (catches a live dir reached through a symlink).
    Resolving only lstat/readlinks the live paths; nothing is opened."""

    def both(items: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(dict.fromkeys(items + tuple(os.path.realpath(i) for i in items)))

    return Rules(
        both(BASE_RULES.live_files),
        both(BASE_RULES.live_prefixes),
        both(BASE_RULES.read_ok_prefixes),
        both(BASE_RULES.read_ok_files),
    )


def _candidates(path: str) -> tuple[str, ...]:
    p = _norm(path)
    return tuple(dict.fromkeys((p, os.path.realpath(p))))


_installed: str | None = None


def guard_installed() -> str | None:
    """None, 'normal' or 'forbid'."""
    return _installed


def forbid_mode() -> bool:
    return os.environ.get("MSM_FORBID_LIVE") == "1" or _installed == "forbid"


def check_write_target(path: str, *, live: bool = False) -> None:
    """Raise LiveWriteBlocked unless writing PATH is allowed (live=True only from the --live code path)."""
    if any(is_live(c, rules=resolved_rules()) for c in _candidates(path)) and (not live or forbid_mode()):
        raise LiveWriteBlocked(path, "write")


_PATH_EVENTS = {
    "os.rename": (0, 1),
    "os.remove": (0,),
    "os.rmdir": (0,),
    "os.mkdir": (0,),
    "os.chmod": (0,),
    "os.chown": (0,),
    "os.truncate": (0,),
    "os.symlink": (0, 1),
    "os.link": (0, 1),
    "shutil.copyfile": (0, 1),
    "shutil.copytree": (0, 1),
    "shutil.rmtree": (0,),
    "shutil.move": (0, 1),
}


def _as_path(value: object) -> str | None:
    if isinstance(value, int) or value is None:
        return None
    try:
        return os.fsdecode(os.fspath(value))  # type: ignore[arg-type]
    except TypeError:
        return None


def install_test_guard(forbid_live: bool = False) -> None:
    """Install the audit hook once per process (idempotent; forbid mode can only be switched on)."""
    global _installed
    if _installed is not None:
        if forbid_live:
            _installed = "forbid"
        return
    _installed = "forbid" if forbid_live else "normal"
    rules = resolved_rules()
    state = threading.local()  # per-thread re-entrancy flag: another thread is never skipped

    def hook(event: str, args: tuple) -> None:
        if event != "open" and event not in _PATH_EVENTS:
            return
        if getattr(state, "busy", False):
            return
        state.busy = True
        try:
            forbid = _installed == "forbid"
            if event == "open":
                path = _as_path(args[0])
                if path is None:
                    return
                mode = args[1] if len(args) > 1 and isinstance(args[1], str) else None
                flags = args[2] if len(args) > 2 and isinstance(args[2], int) else None
                for c in _candidates(path):
                    if is_blocked(c, flags, forbid, rules=rules, mode=mode):
                        raise LiveWriteBlocked(path, "open")
                return
            for idx in _PATH_EVENTS[event]:
                path = _as_path(args[idx]) if idx < len(args) else None
                if path is None:
                    continue
                for c in _candidates(path):
                    if is_blocked(c, WRITE, forbid, rules=rules):
                        raise LiveWriteBlocked(path, event)
        finally:
            state.busy = False

    sys.addaudithook(hook)
