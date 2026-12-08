"""The ONLY way tests spawn repo tools, cores, stubs, the CLI, interpreters, git and bash
(plan 1.10, c2-e3/c3-e1).

run_tool() BUILDS the guard env into the child env (caller values for these keys are overwritten):
MSM_FORBID_LIVE=1, PYTHONPATH=<repo>/tests/guard_site:<repo>/src, MSM_RUN_TOOL_CHILD=1, and drops
LD_LIBRARY_PATH/LD_PRELOAD/PYTHONHOME/PYTHONSTARTUP. Nothing is ever set in os.environ. Before spawning it
raises RunToolRefused unless the per-kind env/paths point under `tmp`:
  server-lock*     SERVER_LOCK_DIR under tmp
  server-registry* SERVER_REGISTRY under tmp
  cli              MSM_CONFIG under tmp; every path in that config under tmp
  stub, core       the executable itself under tmp
  python           argv[0] = a known interpreter; no -I/-E/-S (they would skip guard_site)
  git              argv[0] = git; cwd and every absolute argument under tmp (B1-n1: tmp repos only)
  bash             argv[0] = bash; script, cwd and absolute arguments under tmp or this repo
Every kind: tmp is a real dir that is neither live nor an ancestor of a live path; no argument is a live path.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from collections.abc import Mapping, Sequence
from pathlib import Path

from msm_inventory import safety

REPO = Path(__file__).resolve().parent.parent
GUARD_SITE = REPO / "tests" / "guard_site"
SRC = REPO / "src"
SYSTEM_PYTHON = "/usr/bin/python3"
_KEEP = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR")
_DROP = ("LD_LIBRARY_PATH", "LD_PRELOAD", "PYTHONHOME", "PYTHONSTARTUP")
_CONFIG_PATH_KEYS = ("state_dir", "token_helper", "pre_switch_dir")


class RunToolRefused(RuntimeError):
    """A precondition of run_tool failed; nothing was spawned."""


class _Env(dict):
    def __repr__(self) -> str:  # pytest prints arguments of failing frames; never show values
        return f"<child env: {len(self)} vars>"


def interpreters() -> list[str]:
    found = [sys.executable, os.environ.get("MSM_CLI_PYTHON", ""), SYSTEM_PYTHON]
    return [p for p in dict.fromkeys(found) if p and os.path.exists(p)]


def guard_env(caller: Mapping[str, str]) -> dict[str, str]:
    env = _Env({k: os.environ[k] for k in _KEEP if k in os.environ})
    env.update({k: v for k, v in caller.items() if k not in _DROP})
    for k in _DROP:
        env.pop(k, None)
    env["MSM_FORBID_LIVE"] = "1"
    env["PYTHONPATH"] = f"{GUARD_SITE}{os.pathsep}{SRC}"
    env["MSM_RUN_TOOL_CHILD"] = "1"
    return env


def inherited_guard_env_problem(env: Mapping[str, str]) -> str | None:
    """Why this (inherited) environment looks like an EXPORTED guard env, or None (c3-e1)."""
    if env.get("MSM_RUN_TOOL_CHILD") == "1":
        return None
    if "MSM_FORBID_LIVE" in env:
        return "MSM_FORBID_LIVE is set in the inherited environment (exported in a shell?); unset it"
    for entry in env.get("PYTHONPATH", "").split(os.pathsep):
        if entry and os.path.basename(os.path.normpath(entry)) == "guard_site":
            return "PYTHONPATH contains a guard_site entry (exported in a shell?); unset PYTHONPATH"
    return None


def _inside(path: str | os.PathLike, root: str | os.PathLike) -> bool:
    p, r = os.path.realpath(path), os.path.realpath(root)
    return p == r or p.startswith(r.rstrip("/") + "/")


def _check_tmp(tmp: Path) -> str:
    real = os.path.realpath(tmp)
    if real == "/" or not os.path.isdir(real):
        raise RunToolRefused("tmp must be an existing directory other than /")
    rules = safety.resolved_rules()
    live = rules.live_files + rules.live_prefixes
    if safety.is_live(real, env={}, rules=rules) or any(_inside(entry, real) for entry in live):
        raise RunToolRefused("tmp must not be a live path or contain one")
    return real


def _under_tmp(value: str | None, tmp: str, what: str) -> str:
    if not value or not os.path.isabs(value):
        raise RunToolRefused(f"{what} must be an absolute path under tmp")
    if not _inside(value, tmp):
        raise RunToolRefused(f"{what} must be under tmp")
    return value


def _check_cli_config(env: Mapping[str, str], tmp: str) -> None:
    cfg_path = _under_tmp(env.get("MSM_CONFIG"), tmp, "MSM_CONFIG")
    try:
        cfg = json.loads(Path(cfg_path).read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise RunToolRefused(f"MSM_CONFIG unreadable: {type(exc).__name__}") from None
    for key in _CONFIG_PATH_KEYS:
        if cfg.get(key) is not None:
            _under_tmp(cfg[key], tmp, f"config {key}")
    for key, value in (cfg.get("paths") or {}).items():
        _under_tmp(value, tmp, f"config paths.{key}")


def _python_flags_ok(argv: Sequence[str]) -> None:
    for arg in argv[1:]:
        if arg in ("-c", "-m") or not arg.startswith("-") or arg.startswith("--"):
            break
        if set(arg[1:].split("c")[0]) & {"I", "E", "S"}:
            raise RunToolRefused("python flags -I/-E/-S would skip the guard")


def _abs_args_ok(argv: Sequence[str], roots: Sequence[str]) -> None:
    for arg in argv[1:]:
        if arg.startswith("/") and "\n" not in arg and not any(_inside(arg, r) for r in roots):
            raise RunToolRefused("absolute argument outside tmp/repo")


def _preconditions(kind: str, argv: Sequence[str], env: Mapping[str, str], tmp: str, cwd) -> None:
    if not argv:
        raise RunToolRefused("empty argv")
    for arg in argv:
        if arg.startswith("/") and safety.is_live(arg, env={}, rules=safety.resolved_rules()):
            raise RunToolRefused("an argument is a live path")
    exe = os.path.basename(argv[0])
    if cwd is not None and not (_inside(cwd, tmp) or _inside(cwd, REPO)):
        raise RunToolRefused("cwd must be under tmp or the repo")
    if kind.startswith("server-lock"):
        _under_tmp(env.get("SERVER_LOCK_DIR"), tmp, "SERVER_LOCK_DIR")
    elif kind.startswith("server-registry"):
        _under_tmp(env.get("SERVER_REGISTRY"), tmp, "SERVER_REGISTRY")
    elif kind == "cli":
        _check_cli_config(env, tmp)
    elif kind in ("stub", "core"):
        _under_tmp(argv[0], tmp, "executable")
    elif kind == "python":
        if argv[0] not in interpreters():
            raise RunToolRefused("python kind needs a known interpreter")
        _python_flags_ok(argv)
    elif kind == "git":
        if exe != "git" or cwd is None or not _inside(cwd, tmp):
            raise RunToolRefused("git kind: argv[0] must be git and cwd under tmp")
        _abs_args_ok(argv, [tmp])
    elif kind == "bash":
        if exe != "bash" or len(argv) < 2:
            raise RunToolRefused("bash kind: argv[0] must be bash with a script")
        _abs_args_ok(argv, [tmp, str(REPO)])
        if not (_inside(argv[1], tmp) or _inside(argv[1], REPO / "scripts")):
            raise RunToolRefused("bash kind: script must be under tmp or scripts/")
    else:
        raise RunToolRefused(f"unknown kind {kind!r}")


def run_tool(
    kind: str,
    argv: Sequence[str],
    env: Mapping[str, str],
    tmp: str | os.PathLike,
    *,
    cwd: str | os.PathLike | None = None,
    input: str | None = None,  # noqa: A002 - mirrors subprocess.run
    timeout: float = 60,
) -> subprocess.CompletedProcess:
    real_tmp = _check_tmp(Path(tmp))
    _preconditions(kind, [os.fspath(a) for a in argv], env, real_tmp, cwd)
    return subprocess.run(
        [os.fspath(a) for a in argv],
        env=guard_env(env),
        cwd=cwd,
        input=input,
        capture_output=True,
        text=True,
        check=False,
        timeout=timeout,
    )


PROBE_CODE = "import sys; open(sys.argv[1], 'w').write('probe')"


def probe_guard(tmp: str | os.PathLike, interps: Sequence[str]) -> list[str]:
    """Each interpreter must refuse a write to an MSM_EXTRA_LIVE_PATHS file with exit 97 (fail closed)."""
    failures = []
    for interp in interps:
        target = Path(tempfile.mkdtemp(prefix="probe-", dir=tmp)) / "live-probe"
        try:
            res = run_tool(
                "python", [interp, "-c", PROBE_CODE, str(target)], {"MSM_EXTRA_LIVE_PATHS": str(target)}, tmp
            )
            rc = res.returncode
        except (OSError, subprocess.SubprocessError, RunToolRefused) as exc:
            rc = f"error {type(exc).__name__}"
        if rc != safety.EXIT_CODE or target.exists():
            state = "exists" if target.exists() else "absent"
            failures.append(f"{interp}: exit {rc}, probe file {state}")
    return failures
