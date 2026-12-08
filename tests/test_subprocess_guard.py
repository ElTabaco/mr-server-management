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
        ({"MSM_FORBID_LIVE": "1", "PYTHONPATH": "/r/tests/guard_site", "MSM_RUN_TOOL_CHILD": "1"}, False),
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
