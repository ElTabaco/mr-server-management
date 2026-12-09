"""T25: run_tool (the only spawner), guard_site/sitecustomize.py, session probe, env-leak check."""

import json
import os
import shutil
import sys
from pathlib import Path

import pytest
import subproc

REPO = Path(__file__).resolve().parent.parent
SYS_PY = "/usr/bin/python3"
INTERPRETERS = [sys.executable, SYS_PY]
GUARD_KEYS = (
    "MSM_FORBID_LIVE",
    "PYTHONPATH",
    "MSM_RUN_TOOL_CHILD",
    "LD_LIBRARY_PATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
)
PRINT_ENV = f"import os, json; print(json.dumps({{k: os.environ.get(k) for k in {GUARD_KEYS!r}}}))"


def test_run_tool_builds_the_guard_env_and_overwrites_caller_values(tmp_path):
    caller = {
        "MSM_FORBID_LIVE": "0",
        "PYTHONPATH": "/somewhere/else",
        "MSM_RUN_TOOL_CHILD": "0",
        "LD_LIBRARY_PATH": "/x",
        "PYTHONHOME": "/y",
        "PYTHONSTARTUP": "/z",
    }
    for interp in INTERPRETERS:
        res = subproc.run_tool("python", [interp, "-c", PRINT_ENV], caller, tmp_path)
        assert res.returncode == 0, res.stderr
        got = json.loads(res.stdout)
        assert got["MSM_FORBID_LIVE"] == "1"
        assert got["MSM_RUN_TOOL_CHILD"] == "1"
        assert got["PYTHONPATH"] == f"{REPO}/tests/guard_site{os.pathsep}{REPO}/src"
        assert got["LD_LIBRARY_PATH"] is None and got["PYTHONHOME"] is None and got["PYTHONSTARTUP"] is None


def test_child_env_does_not_inherit_the_parent_environment(tmp_path, monkeypatch):
    monkeypatch.setenv("MSM_SOME_PARENT_ONLY_VAR", "parent")
    code = "import os; print(os.environ.get('MSM_SOME_PARENT_ONLY_VAR'))"
    res = subproc.run_tool("python", [sys.executable, "-c", code], {}, tmp_path)
    assert res.stdout.strip() == "None"


@pytest.fixture
def no_spawn(monkeypatch):
    def refuse(*a, **k):
        raise AssertionError("spawned although the preconditions failed")

    monkeypatch.setattr(subproc.subprocess, "run", refuse)


def _marker_argv(tmp_path):
    marker = tmp_path / "spawned"
    return marker, [sys.executable, "-c", f"open({str(marker)!r}, 'w').write('x')"]


@pytest.mark.parametrize(
    ("kind", "var"),
    [
        ("server-lock", "SERVER_LOCK_DIR"),
        ("server-lock-core", "SERVER_LOCK_DIR"),
        ("server-registry", "SERVER_REGISTRY"),
    ],
)
def test_per_kind_env_missing_or_outside_tmp_is_refused_before_spawning(tmp_path, no_spawn, kind, var):
    marker, argv = _marker_argv(tmp_path)
    for env in ({}, {var: "/opt/data/server-lock"}, {var: str(tmp_path.parent)}, {var: f"{tmp_path}/../x"}):
        with pytest.raises(subproc.RunToolRefused):
            subproc.run_tool(kind, argv, env, tmp_path)
    assert not marker.exists()


def test_cli_kind_needs_a_config_whose_paths_are_all_under_tmp(tmp_path, no_spawn):
    marker, argv = _marker_argv(tmp_path)
    good = {
        "api_url": "http://192.0.2.1:8080",
        "state_dir": str(tmp_path / "state"),
        "paths": {"ssh_config": str(tmp_path / "ssh_config"), "lock_dir": str(tmp_path / "lock")},
        "token_helper": str(tmp_path / "helper.py"),
    }
    for bad in (
        {"state_dir": "/opt/data/server-management"},
        {"paths": {"ssh_config": "/opt/hermes-secrets/ssh/config"}},
        {"token_helper": "/opt/data/bin/hermes_secrets.py"},
        {"pre_switch_dir": "/opt/data/server-management/pre-switch"},
        {"paths": {"llm_registry": "relative/servers.yaml"}},
    ):
        cfg = tmp_path / "config.json"
        cfg.write_text(json.dumps(good | bad))
        with pytest.raises(subproc.RunToolRefused):
            subproc.run_tool("cli", argv, {"MSM_CONFIG": str(cfg)}, tmp_path)
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("cli", argv, {}, tmp_path)
    assert not marker.exists()


def test_stub_kind_needs_the_executable_under_tmp(tmp_path, no_spawn):
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("stub", ["/opt/data/bin/server-lock", "status"], {}, tmp_path)


@pytest.mark.parametrize("flag", ["-I", "-E", "-S", "-IS", "-sE"])
def test_python_kind_refuses_flags_that_would_skip_the_guard(tmp_path, no_spawn, flag):
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("python", [sys.executable, flag, "-c", "pass"], {}, tmp_path)


def test_unknown_kind_and_live_or_root_tmp_are_refused(tmp_path, no_spawn):
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("anything", [sys.executable, "-c", "pass"], {}, tmp_path)
    for bad_tmp in ("/", "/opt/data", "/opt/data/server-lock"):
        with pytest.raises(subproc.RunToolRefused):
            subproc.run_tool("server-lock", ["true"], {"SERVER_LOCK_DIR": bad_tmp}, Path(bad_tmp))


def test_git_and_bash_kinds_stay_in_tmp_or_repo(tmp_path, no_spawn):
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("git", ["git", "status"], {}, tmp_path, cwd="/opt/data")
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("git", ["git", "init", "/opt/data/x"], {}, tmp_path, cwd=tmp_path)
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("bash", ["bash", "/opt/data/bin/ssh-sudo"], {}, tmp_path, cwd=tmp_path)
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("git", ["sh", "-c", "git status"], {}, tmp_path, cwd=tmp_path)


# ---------------------------------------------------------------- the guard really acts in children


@pytest.fixture
def live_file(tmp_path):
    target = tmp_path / "live" / "registry.yaml"
    target.parent.mkdir()
    target.write_text("original\n")
    return target


CHILD_WRITES = {
    "open": "open(T, 'w').write('evil')",
    "atomic": (
        "from msm_inventory import atomic; atomic.write(T, 'evil', state_dir=S, artifact='a', live=True)"
    ),
    "replace": "import os; open(T + '.new', 'w').write('evil'); os.replace(T + '.new', T)",
}


@pytest.mark.parametrize("interp", INTERPRETERS)
@pytest.mark.parametrize("how", sorted(CHILD_WRITES))
def test_live_write_is_refused_in_a_child_under_both_interpreters(tmp_path, live_file, interp, how):
    code = f"T = {str(live_file)!r}; S = {str(tmp_path / 'state')!r}\n" + CHILD_WRITES[how]
    env = {"MSM_EXTRA_LIVE_PATHS": str(live_file)}
    res = subproc.run_tool("python", [interp, "-c", code], env, tmp_path)
    assert res.returncode == 97, res.stderr
    assert "LiveWriteBlocked" in res.stderr
    assert live_file.read_text() == "original\n"


def test_session_probe_passes_with_the_real_guard_site(tmp_path):
    assert subproc.probe_guard(tmp_path, INTERPRETERS) == []


def test_session_probe_reports_a_missing_guard(tmp_path, monkeypatch):
    empty = tmp_path / "empty_guard_site"
    empty.mkdir()
    monkeypatch.setattr(subproc, "GUARD_SITE", empty)
    failures = subproc.probe_guard(tmp_path, [sys.executable])
    assert len(failures) == 1 and "exit 0" in failures[0]


# ---------------------------------------------------------------- env-leak check (pure) + nested sessions


@pytest.mark.parametrize(
    ("env", "bad"),
    [
        ({}, False),
        ({"MSM_FORBID_LIVE": "1"}, True),
        ({"MSM_FORBID_LIVE": "0"}, True),
        ({"PYTHONPATH": f"/x{os.pathsep}/r/tests/guard_site"}, True),
        ({"PYTHONPATH": "/r/tests/guard_site/"}, True),
        ({"PYTHONPATH": "/r/src"}, False),
        (
            {
                "MSM_FORBID_LIVE": "1",
                "PYTHONPATH": "/r/tests/guard_site",
                "MSM_RUN_TOOL_CHILD": "1",
                "MSM_RUN_TOOL_PARENT": str(os.getppid()),
            },
            False,
        ),
        ({"MSM_FORBID_LIVE": "1", "PYTHONPATH": "/r/tests/guard_site", "MSM_RUN_TOOL_CHILD": "1"}, True),
        ({"MSM_FORBID_LIVE": "1", "MSM_RUN_TOOL_CHILD": "0"}, True),
    ],
)
def test_inherited_guard_env_problem(env, bad):
    assert (subproc.inherited_guard_env_problem(env) is not None) is bad


def _nested_copy(tmp_path: Path, empty_guard_site: bool) -> Path:
    root = tmp_path / "nested"
    shutil.copytree(REPO / "src", root / "src", ignore=shutil.ignore_patterns("__pycache__"))
    (root / "tests" / "guard_site").mkdir(parents=True)
    for name in ("conftest.py", "subproc.py", "pgharness.py"):
        shutil.copy2(REPO / "tests" / name, root / "tests" / name)
    if not empty_guard_site:
        shutil.copy2(REPO / "tests" / "guard_site" / "sitecustomize.py", root / "tests" / "guard_site")
    shutil.copy2(REPO / "pyproject.toml", root / "pyproject.toml")
    (root / "tests" / "test_ok.py").write_text("def test_ok():\n    assert True\n")
    return root


NESTED_ENV = {"MSM_ALLOW_NO_PG": "1"}
PYTEST_ARGS = "['-q', '-p', 'no:cacheprovider', 'tests/test_ok.py']"


def _nested(tmp_path, root, pre=""):
    code = f"import os, sys\n{pre}\nimport pytest\nsys.exit(pytest.main({PYTEST_ARGS}))"
    return subproc.run_tool(
        "python", [sys.executable, "-c", code], NESTED_ENV, tmp_path, cwd=root, timeout=120
    )


def test_nested_session_positive_control_passes(tmp_path):
    res = _nested(tmp_path, _nested_copy(tmp_path, empty_guard_site=False))
    assert res.returncode == 0, res.stdout + res.stderr
    assert "1 passed" in res.stdout


def test_nested_session_fails_when_guard_site_is_swapped_for_an_empty_dir(tmp_path):
    res = _nested(tmp_path, _nested_copy(tmp_path, empty_guard_site=True))
    assert res.returncode != 0
    assert "guard probe failed" in res.stdout + res.stderr
    assert "1 passed" not in res.stdout


@pytest.mark.parametrize(
    "pre",
    [
        "os.environ.pop('MSM_RUN_TOOL_CHILD')",  # MSM_FORBID_LIVE=1 + guard PYTHONPATH as if exported
        "os.environ.pop('MSM_RUN_TOOL_CHILD'); os.environ.pop('MSM_FORBID_LIVE')",  # guard PYTHONPATH only
    ],
)
def test_nested_session_with_an_exported_guard_env_fails_at_session_start(tmp_path, pre):
    res = _nested(tmp_path, _nested_copy(tmp_path, empty_guard_site=False), pre)
    assert res.returncode != 0
    assert "exported" in res.stdout + res.stderr
    assert "1 passed" not in res.stdout


# ---------------------------------------------------------------- B2 rework: git/bash confinement (r1)


GIT_ESCAPES = [
    ["git", "--git-dir=/elsewhere/.git", "status"],
    ["git", "--work-tree=/elsewhere", "status"],
    ["git", "-c", "core.worktree=/elsewhere", "status"],
    ["git", "-C", "..", "status"],
    ["git", "-C", "../../projects/x", "reset", "--hard"],
    ["git", "add", "../outside.txt"],
    ["git", "--git-dir", "/elsewhere/.git", "status"],
]


@pytest.mark.parametrize("argv", GIT_ESCAPES, ids=lambda a: " ".join(a[1:]))
def test_git_kind_refuses_every_path_outside_tmp(tmp_path, no_spawn, argv):
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("git", argv, {}, tmp_path, cwd=tmp_path)


@pytest.mark.parametrize(
    "env",
    [
        {"GIT_DIR": "/elsewhere/.git"},
        {"GIT_WORK_TREE": "/elsewhere"},
        {"GIT_INDEX_FILE": "/elsewhere/index"},
        {"GIT_CONFIG_GLOBAL": "/etc/gitconfig"},
        {"GIT_OBJECT_DIRECTORY": "/elsewhere"},
        {"BASH_ENV": "/elsewhere/rc"},
        {"ENV": "/elsewhere/rc"},
    ],
    ids=lambda e: next(iter(e)),
)
def test_path_valued_git_and_shell_env_is_refused(tmp_path, no_spawn, env):
    for kind, argv in (("git", ["git", "status"]), ("python", [sys.executable, "-c", "pass"])):
        with pytest.raises(subproc.RunToolRefused):
            subproc.run_tool(kind, argv, env, tmp_path, cwd=tmp_path)


def test_git_kind_positive_control_and_ceiling(tmp_path):
    env = {"GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_AUTHOR_NAME": "T"}
    res = subproc.run_tool("git", ["git", "init", "-q", "repo"], env, tmp_path, cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    res = subproc.run_tool("git", ["git", "-C", "repo", "status", "--short"], env, tmp_path, cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    (tmp_path / "plain").mkdir()
    res = subproc.run_tool("git", ["git", "rev-parse", "--git-dir"], env, tmp_path, cwd=tmp_path / "plain")
    assert res.returncode != 0  # no discovery above tmp (GIT_CEILING_DIRECTORIES)


@pytest.mark.parametrize(
    ("argv", "cwd"),
    [
        (["bash", "-c", "echo hi"], None),
        (["bash", "-c", "cat /opt/hermes-secrets/ssh/config"], "tmp"),
        (["bash", "--rcfile", "x", "s.sh"], "tmp"),
        (["bash", "s.sh", "../outside"], "tmp"),
        (["bash", "s.sh", "--out=/elsewhere/x"], "tmp"),
        (["bash", "missing.sh"], "tmp"),
    ],
)
def test_bash_kind_refusals(tmp_path, no_spawn, argv, cwd):
    (tmp_path / "s.sh").write_text("echo ok\n")
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("bash", argv, {}, tmp_path, cwd=tmp_path if cwd == "tmp" else cwd)


def test_bash_kind_positive_controls(tmp_path):
    (tmp_path / "s.sh").write_text('echo "ok $1"\n')
    res = subproc.run_tool("bash", ["bash", "s.sh", "arg"], {}, tmp_path, cwd=tmp_path)
    assert res.returncode == 0 and res.stdout == "ok arg\n", res.stderr
    res = subproc.run_tool("bash", ["bash", "-c", "echo hi"], {}, tmp_path, cwd=tmp_path)
    assert res.returncode == 0 and res.stdout == "hi\n", res.stderr


@pytest.mark.parametrize(
    "arg",
    [
        "--file=/opt/hermes-secrets/ssh/config",
        "../../../../../../../../opt/hermes-secrets/ssh/config",
        "/opt/hermes-secrets/ssh/config\nx",
    ],
)
def test_live_arguments_are_refused_in_every_shape(tmp_path, no_spawn, arg):
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("python", [sys.executable, "-c", "pass", arg], {}, tmp_path, cwd=tmp_path)


# ---------------------------------------------------------------- B2 rework: PATH (r3), python flags (r4)


def test_child_path_has_no_live_entries(tmp_path):
    code = "import os; print(os.environ['PATH'])"
    caller = {"PATH": f"/opt/data/bin{os.pathsep}/usr/bin{os.pathsep}/bin"}
    res = subproc.run_tool("python", [sys.executable, "-c", code], caller, tmp_path)
    assert res.returncode == 0, res.stderr
    assert res.stdout.strip().split(os.pathsep) == ["/usr/bin", "/bin"]
    assert "/opt/data/bin" not in subproc.guard_env({})["PATH"].split(os.pathsep)


def test_a_bare_program_name_resolving_to_a_live_tool_is_refused(tmp_path, no_spawn, monkeypatch):
    monkeypatch.setattr(subproc.shutil, "which", lambda name, path=None: "/opt/data/bin/" + name)
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool(
            "server-lock", ["server-lock", "check", "h"], {"SERVER_LOCK_DIR": str(tmp_path)}, tmp_path
        )


@pytest.mark.parametrize("pre", [["-W", "ignore"], ["-X", "dev"], ["-Wignore"], ["-b"]])
@pytest.mark.parametrize("flag", ["-I", "-E", "-S"])
def test_python_flags_after_valued_options_are_still_checked(tmp_path, no_spawn, pre, flag):
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("python", [sys.executable, *pre, flag, "-c", "pass"], {}, tmp_path)


# ---------------------------------------------------------------- B2 rework: SSH guard fails closed (r2)


BROKEN_THEN_RERUN_SITE = """import runpy, sys
for name in [m for m in sys.modules if m == 'msm_inventory' or m.startswith('msm_inventory.')]:
    del sys.modules[name]
sys.path.insert(0, {broken!r})
runpy.run_path({site!r})
print('guard re-installed?!')
"""


def _broken_package(tmp_path: Path) -> Path:
    broken = tmp_path / "broken"
    (broken / "msm_inventory").mkdir(parents=True)
    (broken / "msm_inventory" / "__init__.py").write_text("")
    (broken / "msm_inventory" / "safety.py").write_text("def broken(:\n")
    return broken


@pytest.mark.parametrize("name", ["server-lock", "ssh-sudo"])
def test_guard_install_failure_in_the_lock_tools_exits_3_never_97(tmp_path, name):
    stub = tmp_path / name
    site = REPO / "tests" / "guard_site" / "sitecustomize.py"
    stub.write_text(BROKEN_THEN_RERUN_SITE.format(broken=str(_broken_package(tmp_path)), site=str(site)))
    res = subproc.run_tool("python", [sys.executable, str(stub), "check", "mr-alpha"], {}, tmp_path)
    assert res.returncode == 3, res.stdout + res.stderr
    assert "guard re-installed" not in res.stdout


def test_guard_install_failure_elsewhere_still_exits_97(tmp_path):
    stub = tmp_path / "other-tool"
    site = REPO / "tests" / "guard_site" / "sitecustomize.py"
    stub.write_text(BROKEN_THEN_RERUN_SITE.format(broken=str(_broken_package(tmp_path)), site=str(site)))
    res = subproc.run_tool("python", [sys.executable, str(stub)], {}, tmp_path)
    assert res.returncode == 97, res.stdout + res.stderr


def test_a_live_block_inside_server_lock_exits_3(tmp_path, live_file):
    stub = tmp_path / "server-lock"
    stub.write_text(f"open({str(live_file)!r}, 'w').write('evil')\n")
    env = {"MSM_EXTRA_LIVE_PATHS": str(live_file)}
    res = subproc.run_tool("python", [sys.executable, str(stub), "check", "h"], env, tmp_path)
    assert res.returncode == 3, res.stderr
    assert live_file.read_text() == "original\n"


@pytest.mark.parametrize(
    ("argv", "code"),
    [
        (["/usr/bin/python3", "/opt/data/bin/server-lock", "check", "h"], 3),
        (["/usr/bin/python3", "-s", "/x/server-lock", "refuse", "h"], 3),
        (["/usr/bin/python3", "/x/ssh-sudo"], 3),
        (["/usr/bin/python3", "-c", "pass", "server-lock"], 97),
        (["/usr/bin/python3", "/x/other"], 97),
        ([], 97),
    ],
)
def test_failure_exit_code_rule(argv, code):
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "guard_site_mod", REPO / "tests" / "guard_site" / "sitecustomize.py"
    )
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    assert mod.failure_exit_code(argv) == code


# ---------------------------------------------------------------- B2 rework: leaked-env detection (r10)


def test_a_copied_child_env_is_not_a_real_run_tool_child():
    copied = {"MSM_FORBID_LIVE": "1", "PYTHONPATH": "/r/tests/guard_site", "MSM_RUN_TOOL_CHILD": "1"}
    assert subproc.inherited_guard_env_problem(copied, ppid=4242) is not None
    real = copied | {"MSM_RUN_TOOL_PARENT": "4242"}
    assert subproc.inherited_guard_env_problem(real, ppid=4242) is None
    assert subproc.inherited_guard_env_problem(real, ppid=1) is not None


@pytest.mark.parametrize("var", ["MSM_EXTRA_LIVE_PATHS", "PYTHONHOME", "PYTHONSTARTUP", "LD_LIBRARY_PATH"])
def test_other_exported_guard_related_vars_are_flagged(var):
    assert subproc.inherited_guard_env_problem({var: "/x"}, ppid=1) is not None


def test_run_tool_children_carry_the_parent_pid(tmp_path):
    code = "import os; print(os.environ['MSM_RUN_TOOL_PARENT'], os.getppid())"
    res = subproc.run_tool("python", [sys.executable, "-c", code], {}, tmp_path)
    parent, ppid = res.stdout.split()
    assert parent == ppid == str(os.getpid())


@pytest.mark.parametrize(
    "argv",
    [
        ["ssh", "mr-alpha"],  # would connect
        ["ssh", "-F", "CFG", "mr-alpha"],  # no -G
        ["ssh", "-G", "mr-alpha"],  # no -F: reads ~/.ssh/config
        ["ssh", "-G", "-F", "/etc/ssh/ssh_config", "mr-alpha"],  # config outside tmp
        ["ssh", "-G", "-F", "CFG", "-o", "ProxyCommand=x", "mr-alpha"],  # extra options
        ["ssh", "-G", "-F", "CFG", "mr-alpha;id"],  # not a host pattern
        ["scp", "-G", "-F", "CFG", "mr-alpha"],
    ],
)
def test_ssh_kind_only_runs_ssh_G_with_a_tmp_config(tmp_path, no_spawn, argv):
    """T27 (coder note c4-s1): `ssh -G -F <config under tmp> <alias>` - prints the config, never connects."""
    cfg = tmp_path / "c.conf"
    cfg.write_text("Host *\n", encoding="utf-8")
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("ssh", [str(cfg) if a == "CFG" else a for a in argv], {}, tmp_path)


def test_ssh_kind_refuses_a_server_lock_dir_outside_tmp(tmp_path, no_spawn):
    cfg = tmp_path / "c.conf"
    cfg.write_text("Host *\n", encoding="utf-8")
    argv = ["ssh", "-G", "-F", str(cfg), "mr-alpha"]
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("ssh", argv, {"SERVER_LOCK_DIR": "/opt/data/server-lock"}, tmp_path)


@pytest.mark.parametrize(
    "line",
    [
        'Match exec "/opt/data/bin/server-lock check %n -q"',  # the live guard tool
        "Match exec /usr/bin/true",  # a command outside tmp
        'match host x EXEC "sh -c id"',  # any case, after another criterion, a bare command
        "Include /etc/ssh/ssh_config.d/*.conf",
    ],
)
def test_ssh_kind_refuses_a_config_that_would_run_a_command_outside_tmp(tmp_path, no_spawn, line):
    """B10:t1: ssh -G executes every Match exec of the config - only a tmp stub may be named there."""
    cfg = tmp_path / "c.conf"
    cfg.write_text(f"{line}\nHost *\n", encoding="utf-8")
    with pytest.raises(subproc.RunToolRefused):
        subproc.run_tool("ssh", ["ssh", "-G", "-F", str(cfg), "mr-alpha"], {}, tmp_path)


def test_ssh_kind_accepts_a_match_exec_of_a_tmp_stub(tmp_path):
    if shutil.which("ssh") is None:
        pytest.skip("ssh missing")
    stub = tmp_path / "stub"
    stub.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    stub.chmod(0o700)
    cfg = tmp_path / "c.conf"
    cfg.write_text(f'Match exec "{stub} check %n"\n    User nobody\nHost mr-alpha\n    User svcuser\n')
    res = subproc.run_tool("ssh", ["ssh", "-G", "-F", str(cfg), "mr-alpha"], {}, tmp_path)
    assert res.returncode == 0 and "user svcuser" in res.stdout


def test_ssh_kind_positive_control(tmp_path):
    if shutil.which("ssh") is None:
        pytest.skip("ssh missing")
    cfg = tmp_path / "c.conf"
    cfg.write_text("Host mr-alpha\n    User svcuser\n", encoding="utf-8")
    res = subproc.run_tool("ssh", ["ssh", "-G", "-F", str(cfg), "mr-alpha"], {}, tmp_path)
    assert res.returncode == 0 and "user svcuser" in res.stdout
