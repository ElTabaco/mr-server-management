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
  and on rename/replace (args[0] AND args[1]), remove, rmdir, mkdir, chmod, chown, truncate, symlink, link,
  utime, setxattr/removexattr, sqlite3.connect and shutil copyfile/copytree/rmtree/move touching a live path.
  B2 rework: paths relative to a dir_fd (and fd-valued paths) are resolved through /proc/self/fd (os.open
  is wrapped, because its audit event carries no dir_fd); an unresolvable dir_fd fails closed (a1, r5).
  Removing, moving, chmod/chown-ing or copying onto a directory that CONTAINS a live path is refused too
  (contains_live, a2). Forbid mode also refuses spawns (subprocess.Popen, os.posix_spawn, os.exec, os.spawn,
  os.system, pty.spawn) whose executable, cwd or any argument (also the value of --opt=VALUE, relative args
  resolved against the cwd) is a live path (a3). Audit hooks cannot be removed: only tests install it. The
  guard is Python-only: os.mkfifo/os.mknod raise no audit event, and non-Python grandchildren are guarded
  only by run_tool's argument checks.
"""

from __future__ import annotations

import os
import shutil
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
    "contains_live",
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
    p = os.path.normpath(path if os.path.isabs(path) else os.path.join(os.getcwd(), path))
    return "/" + p.lstrip("/")  # POSIX keeps a leading '//' (a4)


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


def contains_live(path: str, env: Mapping[str, str] | None = None, rules: Rules = BASE_RULES) -> bool:
    """True when PATH is a live path or a directory above one (removing/moving it would touch live files)."""
    p = _norm(path)
    return any(_under(live, p) for live in rules.live_files + rules.live_prefixes + _extra(env))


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


# event -> ((path arg index, dir_fd arg index or None), ...)
_PATH_EVENTS: dict[str, tuple[tuple[int, int | None], ...]] = {
    "os.rename": ((0, 2), (1, 3)),
    "os.remove": ((0, 1),),
    "os.rmdir": ((0, 1),),
    "os.mkdir": ((0, 2),),
    "os.chmod": ((0, 2),),
    "os.chown": ((0, 3),),
    "os.truncate": ((0, None),),
    "os.symlink": ((0, None), (1, 2)),
    "os.link": ((0, 2), (1, 3)),
    "os.utime": ((0, 3),),
    "os.setxattr": ((0, None),),
    "os.removexattr": ((0, None),),
    "sqlite3.connect": ((0, None),),
    "shutil.copyfile": ((0, None), (1, None)),
    "shutil.copytree": ((0, None), (1, None)),
    "shutil.rmtree": ((0, 1),),
    "shutil.move": ((0, None), (1, None)),
}
# event -> path arg indexes that must not be a directory containing a live path (a2)
_ANCESTOR_EVENTS: dict[str, tuple[int, ...]] = {
    "os.rename": (0, 1),
    "os.remove": (0,),
    "os.rmdir": (0,),
    "os.chmod": (0,),
    "os.chown": (0,),
    "shutil.rmtree": (0,),
    "shutil.move": (0, 1),
    "shutil.copytree": (1,),
}
# event -> (executable index or None, argv index, cwd index or None, env index or None)
_SPAWN_EVENTS: dict[str, tuple[int | None, int, int | None, int | None]] = {
    "subprocess.Popen": (0, 1, 2, 3),
    "os.posix_spawn": (0, 1, None, 2),
    "os.exec": (0, 1, None, 2),
    "os.spawn": (1, 2, None, 3),
    "pty.spawn": (None, 0, None, None),
}


_HOOKED = frozenset({"open", "os.system", *_PATH_EVENTS, *_SPAWN_EVENTS})


def _as_path(value: object) -> str | None:
    if isinstance(value, int) or value is None:
        return None
    try:
        return os.fsdecode(os.fspath(value))  # type: ignore[arg-type]
    except TypeError:
        return None


def _fd_path(fd: int) -> str | None:
    """Path an open fd refers to; '' for a non-filesystem fd (pipe, socket); None when unresolvable."""
    try:
        target = os.readlink(f"/proc/self/fd/{fd}")
    except OSError:
        return None
    return target if target.startswith("/") else ""


class _Unresolvable(Exception):
    pass


def _resolve(value: object, dir_fd: object) -> str | None:
    """Absolute-or-cwd-relative path of an audit argument (None = not a path). Raises _Unresolvable."""
    if isinstance(value, int) and not isinstance(value, bool):
        target = _fd_path(value)
        if target is None:
            raise _Unresolvable
        return target or None
    path = _as_path(value)
    if path is None:
        return None
    if isinstance(dir_fd, int) and dir_fd >= 0 and not os.path.isabs(path):
        base = _fd_path(dir_fd)
        if not base:
            raise _Unresolvable
        return os.path.join(base, path)
    return path


def _spawn_target(arg: object, cwd: str) -> list[str]:
    text = _as_path(arg)
    if text is None:
        return []
    out = []
    for cand in (text, text.split("=", 1)[1] if "=" in text else ""):
        if cand and "/" in cand:
            out.append(cand if os.path.isabs(cand) else os.path.join(cwd, cand))
    return out


def _check_spawn(event: str, args: tuple, rules: Rules) -> None:
    def live(path: str) -> bool:
        return any(is_live(c, rules=rules) for c in _candidates(path))

    if event == "os.system":
        command = _as_path(args[0]) if args else None
        prefixes = rules.live_files + rules.live_prefixes + _extra(None)
        if command and any(p in command for p in prefixes):
            raise LiveWriteBlocked(command[:80], event)
        return
    exe_i, argv_i, cwd_i, env_i = _SPAWN_EVENTS[event]
    argv = args[argv_i] if argv_i < len(args) else None
    if isinstance(argv, str | bytes):
        _check_spawn("os.system", (argv,), rules)
        argv = []
    argv = list(argv or [])
    cwd = _as_path(args[cwd_i]) if cwd_i is not None and cwd_i < len(args) else None
    cwd = cwd or os.getcwd()
    if live(cwd):
        raise LiveWriteBlocked(cwd, f"{event} cwd")
    env = args[env_i] if env_i is not None and env_i < len(args) else None
    search_path = (env if isinstance(env, Mapping) else os.environ).get("PATH", os.defpath)
    exe = _as_path(args[exe_i]) if exe_i is not None and exe_i < len(args) else None
    for program in {p for p in (exe, _as_path(argv[0]) if argv else None) if p}:
        found = program if "/" in program else shutil.which(program, path=search_path)
        if found and live(found if os.path.isabs(found) else os.path.join(cwd, found)):
            raise LiveWriteBlocked(program, f"{event} executable")
        if not found:  # decide by path, not by existence: a live tool absent here (CI) is still refused
            for entry in search_path.split(os.pathsep):
                cand = os.path.join(entry or cwd, program)
                if live(cand if os.path.isabs(cand) else os.path.join(cwd, cand)):
                    raise LiveWriteBlocked(program, f"{event} executable")
    for arg in argv:
        for target in _spawn_target(arg, cwd):
            if live(target):
                raise LiveWriteBlocked(target, f"{event} argument")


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

    def check_path(path: str, flags: int | str | None, forbid: bool, what: str, mode: str | None = None):
        for c in _candidates(path):
            if is_blocked(c, flags, forbid, rules=rules, mode=mode):
                raise LiveWriteBlocked(path, what)

    def hook(event: str, args: tuple) -> None:
        if event not in _HOOKED:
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
                check_path(path, flags, forbid, "open", mode)
                return
            if event in _SPAWN_EVENTS or event == "os.system":
                if forbid:
                    _check_spawn(event, args, rules)
                return
            for idx, fd_idx in _PATH_EVENTS[event]:
                value = args[idx] if idx < len(args) else None
                dir_fd = args[fd_idx] if fd_idx is not None and fd_idx < len(args) else None
                try:
                    path = _resolve(value, dir_fd)
                except _Unresolvable:
                    raise LiveWriteBlocked(str(value), f"{event} (unresolvable dir_fd/fd)") from None
                if path is None:
                    continue
                check_path(path, WRITE, forbid, event)
                if idx in _ANCESTOR_EVENTS.get(event, ()) and any(
                    contains_live(c, rules=rules) for c in _candidates(path)
                ):
                    raise LiveWriteBlocked(path, f"{event} (contains a live path)")
        finally:
            state.busy = False

    sys.addaudithook(hook)
    _wrap_os_open(check_path)


def _wrap_os_open(check_path) -> None:
    """os.open's audit event has no dir_fd: resolve dir_fd-relative opens before the real open (a1/r5)."""
    import posix

    original = os.open

    def guarded_open(path, flags, mode=0o777, *, dir_fd=None):
        if dir_fd is not None:
            try:
                target = _resolve(path, dir_fd)
            except _Unresolvable:
                raise LiveWriteBlocked(str(path), "open (unresolvable dir_fd)") from None
            if target is not None:
                check_path(target, flags, _installed == "forbid", "open")
        return original(path, flags, mode, dir_fd=dir_fd)

    guarded_open.__wrapped__ = original  # type: ignore[attr-defined]
    os.open = guarded_open
    posix.open = guarded_open  # type: ignore[attr-defined]
    if original in os.supports_dir_fd:
        os.supports_dir_fd.add(guarded_open)
