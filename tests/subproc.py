"""The ONLY way tests spawn repo tools, cores, stubs, the CLI, interpreters, git and bash
(plan 1.10, c2-e3/c3-e1).

run_tool() BUILDS the guard env into the child env (caller values for these keys are overwritten):
MSM_FORBID_LIVE=1, PYTHONPATH=<repo>/tests/guard_site:<repo>/src, MSM_RUN_TOOL_CHILD=1,
MSM_RUN_TOOL_PARENT=<this pid> (r10), PATH without live entries such as /opt/data/bin (r3), and drops
LD_LIBRARY_PATH/LD_PRELOAD/PYTHONHOME/PYTHONSTARTUP. git children also get GIT_CEILING_DIRECTORIES=<parent of
tmp>. Nothing is ever set in os.environ. Before spawning it raises RunToolRefused unless the per-kind
env/paths point under `tmp`:
  server-lock*     SERVER_LOCK_DIR under tmp
  server-registry* SERVER_REGISTRY under tmp
  cli              MSM_CONFIG under tmp; every path in that config under tmp
  stub, core       the executable itself under tmp
  python           argv[0] = a known interpreter; no -I/-E/-S, also after -W/-X values (they skip guard_site)
  git              argv[0] = git; cwd under tmp; every non-option argument and every option VALUE
                   (--git-dir=V, -c key=V, -C V) resolved against the cwd lies under tmp (B1-n1, r1)
  bash             argv[0] = bash; either `bash SCRIPT ARGS` with SCRIPT an existing file under tmp or
                   scripts/, or `bash -c CMD` with the cwd under tmp and no live path in CMD; every other
                   argument / option value resolved against the cwd lies under tmp or this repo (r1)
  ssh              exactly `ssh -G -F CONFIG ALIAS` (prints the evaluated config, never connects), CONFIG
                   under tmp, SERVER_LOCK_DIR unset or under tmp (T27, coder note c4-s1)
  installer        argv = a known interpreter + this repo's hermes/install.py + arguments; every argument that
                   is a path lies under tmp, a --config file names only paths under tmp (like `cli`),
                   MSM_CONFIG and SERVER_LOCK_DIR (when set) under tmp (T60)
Every kind: tmp is a real dir that is neither live nor an ancestor of a live path; the cwd is under tmp or
the repo; no argument (also --opt=VALUE values and relative paths, resolved against the cwd) is a live path;
argv[0] does not resolve (PATH lookup) to a live tool; caller env has no BASH_ENV/ENV and no GIT_* variable
except the identity ones, GIT_CONFIG_NOSYSTEM and GIT_CONFIG_GLOBAL=/dev/null or under tmp (r1).
"""

from __future__ import annotations

import json
import os
import re
import shutil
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
_GIT_ENV_OK = {
    "GIT_AUTHOR_NAME",
    "GIT_AUTHOR_EMAIL",
    "GIT_AUTHOR_DATE",
    "GIT_COMMITTER_NAME",
    "GIT_COMMITTER_EMAIL",
    "GIT_COMMITTER_DATE",
    "GIT_CONFIG_NOSYSTEM",
    "GIT_TERMINAL_PROMPT",
}
_SHELL_ENV_REFUSED = ("BASH_ENV", "ENV")
_EXPORTED_VARS = ("MSM_EXTRA_LIVE_PATHS", "PYTHONHOME", "PYTHONSTARTUP", "LD_LIBRARY_PATH")


class RunToolRefused(RuntimeError):
    """A precondition of run_tool failed; nothing was spawned."""


class _Env(dict):
    def __repr__(self) -> str:  # pytest prints arguments of failing frames; never show values
        return f"<child env: {len(self)} vars>"


def _live(path: str) -> bool:
    rules = safety.resolved_rules()
    return any(safety.is_live(c, env={}, rules=rules) for c in (path, os.path.realpath(path)))


def _safe_path_var(value: str) -> str:
    """PATH without empty, relative or live entries (r3: never /opt/data/bin)."""
    keep = [e for e in value.split(os.pathsep) if e and os.path.isabs(e) and not _live(e)]
    return os.pathsep.join(dict.fromkeys(keep))


def interpreters() -> list[str]:
    child_path = _safe_path_var(os.environ.get("PATH", os.defpath))
    found = [
        sys.executable,
        os.environ.get("MSM_CLI_PYTHON", ""),
        SYSTEM_PYTHON,
        shutil.which("python3", path=child_path) or "",
    ]
    return [p for p in dict.fromkeys(found) if p and os.path.exists(p)]


def guard_env(caller: Mapping[str, str], *, git_ceiling: str | None = None) -> dict[str, str]:
    env = _Env({k: os.environ[k] for k in _KEEP if k in os.environ})
    env.update({k: v for k, v in caller.items() if k not in _DROP})
    for k in _DROP:
        env.pop(k, None)
    env["PATH"] = _safe_path_var(env.get("PATH", os.defpath))
    env["MSM_FORBID_LIVE"] = "1"
    env["PYTHONPATH"] = f"{GUARD_SITE}{os.pathsep}{SRC}"
    env["MSM_RUN_TOOL_CHILD"] = "1"
    env["MSM_RUN_TOOL_PARENT"] = str(os.getpid())
    if git_ceiling is not None:
        env["GIT_CEILING_DIRECTORIES"] = git_ceiling
    return env


def inherited_guard_env_problem(env: Mapping[str, str], ppid: int | None = None) -> str | None:
    """Why this (inherited) environment looks like an EXPORTED guard env, or None (c3-e1, r10).

    Only a REAL run_tool child is exempt: MSM_RUN_TOOL_CHILD=1 and MSM_RUN_TOOL_PARENT = our parent's pid
    (a shell that exported a copied child env fails this)."""
    ppid = os.getppid() if ppid is None else ppid
    if env.get("MSM_RUN_TOOL_CHILD") == "1" and env.get("MSM_RUN_TOOL_PARENT") == str(ppid):
        return None
    if "MSM_FORBID_LIVE" in env:
        return "MSM_FORBID_LIVE is set in the inherited environment (exported in a shell?); unset it"
    if "MSM_RUN_TOOL_CHILD" in env:
        return "MSM_RUN_TOOL_CHILD is set but this is no run_tool child (copied env exported?); unset it"
    for entry in env.get("PYTHONPATH", "").split(os.pathsep):
        if entry and os.path.basename(os.path.normpath(entry)) == "guard_site":
            return "PYTHONPATH contains a guard_site entry (exported in a shell?); unset PYTHONPATH"
    for var in _EXPORTED_VARS:
        if var in env:
            return f"{var} is set in the inherited environment (exported in a shell?); unset it"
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
    args = list(argv[1:])
    i = 0
    while i < len(args):
        arg = args[i]
        if arg in ("-c", "-m", "-", "--") or not arg.startswith("-"):
            break
        if arg.startswith("--"):
            i += 2 if arg == "--check-hash-based-pycs" else 1
            continue
        if arg in ("-W", "-X"):  # the value is the next argument (r4)
            i += 2
            continue
        flags = arg[1:].split("c")[0]
        if flags[:1] in ("W", "X"):  # -Wignore / -Xdev: the rest is a value
            i += 1
            continue
        if set(flags) & {"I", "E", "S"}:
            raise RunToolRefused("python flags -I/-E/-S would skip the guard")
        i += 1


def _values(arg: str) -> list[str]:
    """The path-like parts of one argument: the argument (unless it is an option) and any '=' value."""
    out = [] if arg.startswith("-") else [arg]
    if "=" in arg:
        out.append(arg.split("=", 1)[1])
    return [v for v in out if v]


def _resolve(value: str, cwd: str) -> str:
    return value if os.path.isabs(value) else os.path.join(cwd, value)


def _args_under(argv: Sequence[str], cwd: str, roots: Sequence[str], what: str) -> None:
    for arg in argv:
        for value in _values(arg):
            if not any(_inside(_resolve(value, cwd), r) for r in roots):
                raise RunToolRefused(f"{what}: an argument resolves outside tmp")


def _check_env(env: Mapping[str, str], tmp: str) -> None:
    for key, value in env.items():
        if key in _SHELL_ENV_REFUSED:
            raise RunToolRefused(f"{key} is refused (a shell would source it)")
        if key == "GIT_CONFIG_GLOBAL":
            if value != os.devnull and not (os.path.isabs(value) and _inside(value, tmp)):
                raise RunToolRefused("GIT_CONFIG_GLOBAL must be /dev/null or under tmp")
        elif key.startswith("GIT_") and key not in _GIT_ENV_OK:
            raise RunToolRefused(f"{key} is refused (git path/behaviour override)")


def _check_bash(argv: Sequence[str], tmp: str, cwd: str, explicit_cwd) -> None:
    if len(argv) < 2:
        raise RunToolRefused("bash kind: a script or -c CMD is required")
    if argv[1] == "-c":
        if explicit_cwd is None or not _inside(explicit_cwd, tmp) or len(argv) < 3:
            raise RunToolRefused("bash kind: -c only with a command and the cwd under tmp")
        rules = safety.resolved_rules()
        if any(p in argv[2] for p in rules.live_files + rules.live_prefixes):
            raise RunToolRefused("bash kind: the command mentions a live path")
        _args_under(argv[3:], cwd, [tmp], "bash kind")
        return
    if argv[1].startswith("-"):
        raise RunToolRefused("bash kind: no bash options except -c")
    script = _resolve(argv[1], cwd)
    if not os.path.isfile(script) or not (_inside(script, tmp) or _inside(script, REPO / "scripts")):
        raise RunToolRefused("bash kind: the script must be an existing file under tmp or scripts/")
    _args_under(argv[2:], cwd, [tmp, str(REPO)], "bash kind")


_SSH_ALIAS = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
_SSH_EXEC = re.compile(r"(?i)^\s*match\b.*?\bexec\b\s*=?\s*(.*)$")
_SSH_INCLUDE = re.compile(r"(?i)^\s*include\b")


def _check_ssh(argv: Sequence[str], env: Mapping[str, str], tmp: str, cwd: str) -> None:
    """Exactly `ssh -G -F <config under tmp> <alias>`: -G only prints the evaluated config, never connects."""
    if (
        len(argv) != 5
        or os.path.basename(argv[0]) != "ssh"
        or argv[1:3] != ["-G", "-F"]
        or not _SSH_ALIAS.fullmatch(argv[4])
    ):
        raise RunToolRefused("ssh kind: argv must be ssh -G -F CONFIG ALIAS")
    config = _resolve(argv[3], cwd)
    _under_tmp(config, tmp, "ssh -F config")
    _check_ssh_commands(config, tmp)
    if env.get("SERVER_LOCK_DIR") is not None:
        _under_tmp(env["SERVER_LOCK_DIR"], tmp, "SERVER_LOCK_DIR")


def _check_ssh_commands(config: str, tmp: str) -> None:
    """B10:t1: `ssh -G` runs every `Match exec` command - each must be a program under tmp (a stub), never the
    live guard tool; Include (another file, unchecked) is refused."""
    import shlex

    from msm_inventory.generators.ssh_guard import GUARD_PATH

    try:
        with open(config, encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except (OSError, UnicodeDecodeError):
        raise RunToolRefused("ssh kind: the config cannot be read") from None
    for line in lines:
        if _SSH_INCLUDE.match(line):
            raise RunToolRefused("ssh kind: Include is not allowed in a test config")
        m = _SSH_EXEC.match(line)
        if m is None:
            continue
        try:
            words = shlex.split(m.group(1))
        except ValueError:
            raise RunToolRefused("ssh kind: unparseable Match exec") from None
        program = shlex.split(words[0])[0] if words else ""
        if GUARD_PATH in line or not program.startswith("/") or not _inside(os.path.realpath(program), tmp):
            raise RunToolRefused("ssh kind: Match exec must run a program under tmp")


INSTALLER = REPO / "hermes" / "install.py"


def _check_installer(argv: Sequence[str], env: Mapping[str, str], tmp: str, cwd: str) -> None:
    if len(argv) < 2 or argv[0] not in interpreters():
        raise RunToolRefused("installer kind: argv must be a known interpreter + hermes/install.py")
    if os.path.realpath(_resolve(argv[1], cwd)) != os.path.realpath(INSTALLER):
        raise RunToolRefused("installer kind: argv[1] must be this repo's hermes/install.py")
    _python_flags_ok(argv[:1])
    rest = list(argv[2:])
    for i, arg in enumerate(rest):
        for value in _values(arg):
            if "/" in value or value.startswith("."):
                _under_tmp(_resolve(value, cwd), tmp, "installer argument")
        if arg == "--config" and i + 1 < len(rest):
            _check_cli_config({"MSM_CONFIG": _resolve(rest[i + 1], cwd)}, tmp)
    for key in ("MSM_CONFIG", "SERVER_LOCK_DIR"):
        if env.get(key) is not None:
            _under_tmp(env[key], tmp, key)


def _preconditions(kind: str, argv: Sequence[str], env: Mapping[str, str], tmp: str, cwd) -> None:
    if not argv:
        raise RunToolRefused("empty argv")
    eff_cwd = os.fspath(cwd) if cwd is not None else os.getcwd()
    if not (_inside(eff_cwd, tmp) or _inside(eff_cwd, REPO)):
        raise RunToolRefused("cwd must be under tmp or the repo")
    for arg in argv:
        for value in [arg, *_values(arg)]:
            if ("/" in value or value.startswith("..")) and _live(_resolve(value, eff_cwd)):
                raise RunToolRefused("an argument is a live path")
    _check_env(env, tmp)
    if "/" not in argv[0]:
        found = shutil.which(
            argv[0], path=_safe_path_var(env.get("PATH", os.environ.get("PATH", os.defpath)))
        )
        if found and _live(found):
            raise RunToolRefused("argv[0] resolves to a live tool")
    exe = os.path.basename(argv[0])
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
        _args_under(argv[1:], eff_cwd, [tmp], "git kind")
    elif kind == "bash":
        if exe != "bash":
            raise RunToolRefused("bash kind: argv[0] must be bash")
        _check_bash(argv, tmp, eff_cwd, cwd)
    elif kind == "ssh":
        _check_ssh(argv, env, tmp, eff_cwd)
    elif kind == "installer":
        _check_installer(argv, env, tmp, eff_cwd)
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
    ceiling = os.path.dirname(real_tmp) if kind == "git" else None
    return subprocess.run(
        [os.fspath(a) for a in argv],
        env=guard_env(env, git_ceiling=ceiling),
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
