"""T60: hermes/install.py - pre-switch copy, install into a tmp prefix, --dry-run, --drop-pre-switch
(plan 1.16, c3-a1, s1, A1). Every path (prefix, lib, config, tools, artifacts, pre-switch dir) is under tmp;
the installer runs only through run_tool kind `installer`.
"""

import hashlib
import json
import os
import stat
from pathlib import Path

import pytest
from installer_fixtures import ALPHA, INSTALLER, Layout, Poller
from subproc import REPO, RunToolRefused, run_tool

ROLES = {
    "ssh_config",
    "ssh_sudo",
    "lock_registry",
    "llm_registry",
    "server_groups",
    "server_lock",
    "server_registry",
}


@pytest.fixture
def lay(tmp_path):
    return Layout(tmp_path)


# ---------------------------------------------------------------- pre-switch copy


def test_pre_switch_copy_writes_7_files_and_a_verified_manifest(lay):
    res = lay.pre_switch_copy()
    assert res.returncode == 0, res.stderr
    assert stat.S_IMODE(os.stat(lay.pre).st_mode) == 0o700
    manifest = json.loads((lay.pre / "manifest.json").read_text(encoding="utf-8"))
    files = {f["role"]: f for f in manifest["files"]}
    assert set(files) == ROLES
    for role, f in files.items():
        copy = lay.pre / role
        assert stat.S_IMODE(os.stat(copy).st_mode) == 0o600
        assert hashlib.sha256(copy.read_bytes()).hexdigest() == f["sha256"]
        assert copy.read_bytes() == Path(f["path"]).read_bytes()
        assert {"path", "sha256", "size", "mode", "uid", "gid"} <= set(f)
    assert files["server_lock"]["mode"] == 0o750 and files["server_registry"]["mode"] == 0o640


def test_pre_switch_copy_is_refused_when_the_dir_exists(lay):
    lay.pre.mkdir(parents=True)
    res = lay.pre_switch_copy()
    assert res.returncode == 3 and "exists" in res.stderr
    assert os.listdir(lay.pre) == []


def test_pre_switch_copy_is_refused_when_a_source_is_missing(lay):
    (lay.live / "ssh-sudo").unlink()
    res = lay.pre_switch_copy()
    assert res.returncode == 3 and "ssh_sudo" in res.stderr
    assert not lay.pre.exists()


def test_pre_switch_copy_is_refused_while_a_host_is_unlocked(tmp_path):
    lay = Layout(tmp_path, all_locked=False)
    res = lay.pre_switch_copy()
    assert res.returncode == 3 and "UNLOCKED" in res.stderr and ALPHA not in res.stderr
    assert not lay.pre.exists()


def test_pre_switch_copy_is_refused_when_a_tool_is_already_a_wrapper(lay):
    lay.server_lock.write_bytes((REPO / "hermes" / "server-lock").read_bytes())
    res = lay.pre_switch_copy()
    assert res.returncode == 3 and "wrapper" in res.stderr
    assert not lay.pre.exists()


# ---------------------------------------------------------------- install


def test_install_without_a_verified_pre_switch_copy_changes_nothing(lay):
    before = lay.snapshot()
    res = lay.install()  # no copy at all
    assert res.returncode == 3, res.stderr
    assert lay.pre_switch_copy().returncode == 0
    (lay.pre / "ssh_config").write_bytes(b"tampered\n")
    res = lay.install()
    assert res.returncode == 3 and "manifest" in res.stderr
    assert lay.snapshot() == before and not lay.prefix.exists() and not lay.lib.exists()


def test_install_into_a_tmp_prefix(lay):
    assert lay.pre_switch_copy().returncode == 0
    original = {p: p.read_bytes() for p in lay.tools()}
    codes = {h: lay.check(h).returncode for h in lay.hosts()}
    assert set(codes.values()) == {3}  # all LOCKED
    with Poller(lay.server_lock) as poll:
        res = lay.install()
    assert res.returncode == 0, res.stderr
    assert poll.polls > 0 and poll.misses == 0  # an executable server-lock at every instant
    core = lay.bin / "server-lock-core"
    assert core.read_bytes() == original[lay.server_lock]
    assert stat.S_IMODE(os.stat(core).st_mode) == 0o750
    reg_core = lay.skill / "server-registry-core.py"
    assert reg_core.read_bytes() == original[lay.server_registry]
    assert lay.server_lock.read_bytes() == (REPO / "hermes" / "server-lock").read_bytes()
    assert lay.server_registry.read_bytes() == (REPO / "hermes" / "server-registry").read_bytes()
    for sibling in (lay.bin / "server-lock.msm.json", lay.skill / "server-registry.msm.json"):
        doc = json.loads(sibling.read_text(encoding="utf-8"))
        python = str(lay.prefix / "venv" / "bin" / "python")  # B14-D1: the interpreter with PyYAML
        assert doc == {"msm_config": str(lay.config), "lib_dir": str(lay.lib), "python": python}
    assert (lay.lib / "msm_inventory" / "lockops.py").is_file()
    assert {h: lay.check(h).returncode for h in lay.hosts()} == codes  # the wrapper answers like before
    launcher = lay.prefix / "bin" / "inventory"
    assert os.access(launcher, os.X_OK)
    assert str(lay.config) in launcher.read_text(encoding="utf-8")


def test_the_installed_launcher_runs_the_installed_lib(lay):
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    res = run_tool("stub", [str(lay.prefix / "bin" / "inventory"), "--help"], {}, lay.tmp)
    assert res.returncode == 0 and "migration" in res.stdout, res.stderr


def test_a_second_install_is_a_no_op(lay):
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    before = lay.snapshot()
    res = lay.install()
    assert res.returncode == 0, res.stderr
    assert lay.snapshot() == before


def test_dry_run_changes_nothing(lay):
    assert lay.pre_switch_copy().returncode == 0
    before = lay.snapshot()
    res = lay.install("--dry-run")
    assert res.returncode == 0 and "dry-run" in res.stdout
    assert lay.snapshot() == before and not lay.prefix.exists() and not lay.lib.exists()


@pytest.mark.parametrize("drop", ["--prefix", "--config", "--lib", "--pre-switch"])
def test_a_missing_argument_is_exit_2(lay, drop):
    args = ["--prefix", str(lay.prefix), "--config", str(lay.config), "--lib", str(lay.lib)]
    args += ["--pre-switch", str(lay.pre)]
    i = args.index(drop)
    res = lay.installer(args[:i] + args[i + 2 :])
    assert res.returncode == 2


def test_no_mode_at_all_is_exit_2(lay):
    assert lay.installer([]).returncode == 2


# ---------------------------------------------------------------- drop


def test_drop_pre_switch_removes_only_a_verified_copy(lay):
    assert lay.pre_switch_copy().returncode == 0
    (lay.pre / "cron-id").write_text("omega01\n", encoding="utf-8")  # c4-e6: ignored by the verification
    other = lay.tmp / "not-a-copy"
    other.mkdir()
    (other / "x").write_text("x", encoding="utf-8")
    assert lay.installer(["--drop-pre-switch", str(other)]).returncode == 3
    assert (other / "x").exists()
    (lay.pre / "ssh_sudo").write_bytes(b"tampered")
    assert lay.installer(["--drop-pre-switch", str(lay.pre)]).returncode == 3
    assert lay.pre.exists()


def test_drop_pre_switch_of_a_valid_copy(lay):
    assert lay.pre_switch_copy().returncode == 0
    (lay.pre / "cron-id").write_text("omega01\n", encoding="utf-8")
    res = lay.installer(["--drop-pre-switch", str(lay.pre)])
    assert res.returncode == 0, res.stderr
    assert not lay.pre.exists()


# ---------------------------------------------------------------- run_tool kind installer


def test_run_tool_refuses_an_installer_path_argument_outside_tmp(lay, tmp_path_factory):
    outside = tmp_path_factory.mktemp("elsewhere")
    with pytest.raises(RunToolRefused):
        run_tool("installer", ["python3", str(INSTALLER), "--drop-pre-switch", str(outside)], {}, lay.tmp)
    with pytest.raises(RunToolRefused):
        run_tool("installer", [str(INSTALLER), "--drop-pre-switch", str(lay.pre)], {}, lay.tmp)


def test_run_tool_refuses_a_config_naming_a_path_outside_tmp(lay, tmp_path_factory):
    outside = tmp_path_factory.mktemp("elsewhere")
    doc = lay.config_doc()
    doc["paths"]["ssh_config"] = str(outside / "ssh_config")
    lay.config.write_text(json.dumps(doc), encoding="utf-8")
    with pytest.raises(RunToolRefused):
        lay.pre_switch_copy()


# ---------------------------------------------------------------- B14-D1: interpreter without PyYAML


def _no_yaml_python(tmp: Path) -> str:
    """A bare venv of this interpreter's base under tmp: no PyYAML (like /usr/bin/python3 on the host)."""
    import sys

    venv = tmp / "noyaml"
    res = run_tool("python", [sys.executable, "-m", "venv", "--without-pip", str(venv)], {}, tmp)
    assert res.returncode == 0, res.stderr
    return str(venv / "bin" / "python")


def _unlock_in_copy(lay, name: str) -> None:
    reg = lay.lock / "registry.yaml"
    lines, out, mine = reg.read_text(encoding="utf-8").split("\n"), [], False
    values = {
        "state": "UNLOCKED",
        "unlocked_for": "omega-task",
        "unlocked_by_text": "omega",
        "unlocked_at": "x",
    }
    for line in lines:
        if line.startswith("  - name: "):
            mine = json.loads(line[len("  - name: ") :]) == name
        key = line[4:].split(":", 1)[0]
        if mine and line.startswith("    ") and key in values:
            line = f"    {key}: {json.dumps(values[key])}"
        out.append(line)
    reg.write_text("\n".join(out), encoding="utf-8")


def _imports_yaml(tmp: Path, python: str) -> bool:
    """run_tool kind stub needs an executable under tmp (a venv python resolves outside it): a sh script."""
    probe = tmp / "probe-yaml"
    probe.write_text(f'#!/bin/sh\nexec "{python}" -c "import yaml"\n', encoding="utf-8")
    probe.chmod(0o700)
    return run_tool("stub", [str(probe)], {}, tmp).returncode == 0


def test_b14_d1_the_installed_venv_has_pyyaml(lay):
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    venv_python = str(lay.prefix / "venv" / "bin" / "python")
    assert _imports_yaml(lay.tmp, venv_python)


def test_b14_d1_check_and_relock_work_under_an_interpreter_without_pyyaml(lay):
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    python = _no_yaml_python(lay.tmp)
    assert not _imports_yaml(lay.tmp, python)  # really without
    env = {"SERVER_LOCK_DIR": str(lay.lock)}

    def run(*args, extra=None):
        return run_tool(
            "server-lock", [python, str(lay.server_lock), *args], {**env, **(extra or {})}, lay.tmp
        )

    assert {h: run("check", h, "-q").returncode for h in lay.hosts()} == dict.fromkeys(lay.hosts(), 3)
    _unlock_in_copy(lay, ALPHA)
    assert run("check", ALPHA, "-q").returncode == 0  # never 3 for an allowed host
    assert run("refuse", ALPHA).returncode == 3
    res = run(
        "relock",
        ALPHA,
        extra={"SERVER_MANAGEMENT_API_URL": "http://127.0.0.1:9", "SERVER_MANAGEMENT_API_TOKEN": "t" * 40},
    )
    assert res.returncode == 0 and "Traceback" not in res.stderr, res.stderr
    assert run("check", ALPHA, "-q").returncode == 3  # never 0 for a locked one
