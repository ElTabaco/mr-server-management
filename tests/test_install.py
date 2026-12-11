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


@pytest.mark.parametrize("body", ["exit 1", "kill -9 $$"])
def test_b16_k5_relock_stays_local_when_the_sibling_python_fails_at_start(lay, body):
    """B16:k5: relock must not depend on the venv interpreter starting. The sibling `python` exits 1 (or dies)
    at start-up -> the wrapper still relocks through the core: registry LOCKED, check = 3."""
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    python = _no_yaml_python(lay.tmp)
    broken = lay.tmp / "broken-python"
    broken.write_text(f"#!/bin/sh\n{body}\n", encoding="utf-8")
    broken.chmod(0o700)
    sibling = lay.server_lock.parent / "server-lock.msm.json"
    doc = json.loads(sibling.read_text(encoding="utf-8"))
    doc["python"] = str(broken)
    sibling.write_text(json.dumps(doc), encoding="utf-8")
    env = {"SERVER_LOCK_DIR": str(lay.lock)}

    def run(*args, extra=None):
        return run_tool(
            "server-lock", [python, str(lay.server_lock), *args], {**env, **(extra or {})}, lay.tmp
        )

    _unlock_in_copy(lay, ALPHA)
    assert run("check", ALPHA, "-q").returncode == 0
    res = run(
        "relock",
        ALPHA,
        extra={"SERVER_MANAGEMENT_API_URL": "http://127.0.0.1:9", "SERVER_MANAGEMENT_API_TOKEN": "t" * 40},
    )
    assert run("check", ALPHA, "-q").returncode == 3, res.stderr  # LOCKED whatever the sibling python did
    assert "core relock" in res.stderr


@pytest.mark.parametrize("args", [["--reason", "window over"], ["--reason=window over"]])
def test_b18_k1_the_core_fallback_gets_host_or_all_only(lay, args):
    """B18:k1: wrapper-only options (--reason) are unknown to the core's argparse - the fallback passes HOST
    (or --all) only, so a broken sibling python still ends LOCKED."""
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    python = _no_yaml_python(lay.tmp)
    broken = lay.tmp / "broken-python"
    broken.write_text("#!/bin/sh\nexit 1\n", encoding="utf-8")
    broken.chmod(0o700)
    sibling = lay.server_lock.parent / "server-lock.msm.json"
    doc = json.loads(sibling.read_text(encoding="utf-8"))
    doc["python"] = str(broken)
    sibling.write_text(json.dumps(doc), encoding="utf-8")
    env = {"SERVER_LOCK_DIR": str(lay.lock)}

    def run(*a, extra=None):
        return run_tool("server-lock", [python, str(lay.server_lock), *a], {**env, **(extra or {})}, lay.tmp)

    _unlock_in_copy(lay, ALPHA)
    assert run("check", ALPHA, "-q").returncode == 0
    api = {"SERVER_MANAGEMENT_API_URL": "http://127.0.0.1:9", "SERVER_MANAGEMENT_API_TOKEN": "t" * 40}
    res = run("relock", ALPHA, *args, extra=api)
    assert run("check", ALPHA, "-q").returncode == 3, res.stderr
    assert res.returncode == 0 and "core relock" in res.stderr


# ---------------------------------------------------------------- B15 rework


def _state(lay) -> tuple:
    """What a mode could change: tools, artifacts, config, the pre-switch dir, prefix, the hermes log."""
    pre = sorted(os.listdir(lay.pre)) if lay.pre.exists() else None
    log = lay.hermes.parent / "fake-hermes.log"
    return (
        lay.snapshot(),
        lay.config.read_bytes(),
        pre,
        lay.prefix.exists() and sorted(os.listdir(lay.prefix)),
        log.exists(),
    )


def _rollback_args(lay) -> list[str]:
    return [
        "--rollback",
        "--pre-switch",
        str(lay.pre),
        "--config",
        str(lay.config),
        "--prefix",
        str(lay.prefix),
        "--hermes-bin",
        str(lay.hermes),
        "--authorization",
        "owner: omega preview",
    ]


@pytest.mark.parametrize("mode", ["rollback", "drop-pre-switch", "pre-switch-copy"])
def test_b15_i1_dry_run_with_any_mode_is_exit_2_and_changes_nothing(lay, mode):
    """--dry-run must never perform a real change: with --prefix given (which --rollback requires) every
    non-install mode is refused before anything happens."""
    if mode != "pre-switch-copy":  # the copy mode needs the originals in place (no copy, no install yet)
        assert lay.pre_switch_copy().returncode == 0
        assert lay.install().returncode == 0
    if mode == "rollback":
        args = _rollback_args(lay)
    elif mode == "drop-pre-switch":
        args = ["--drop-pre-switch", str(lay.pre), "--prefix", str(lay.prefix)]
    else:
        args = [
            "--pre-switch-copy",
            str(lay.pre),
            "--config",
            str(lay.config),
            "--server-lock",
            str(lay.server_lock),
            "--server-registry",
            str(lay.server_registry),
            "--prefix",
            str(lay.prefix),
        ]
    before = _state(lay)
    res = lay.installer([*args, "--dry-run"])
    assert res.returncode == 2, res.stdout + res.stderr
    assert "--dry-run" in res.stderr
    assert _state(lay) == before
    if mode == "pre-switch-copy":
        assert not lay.pre.exists()


def _reseal(pre: Path, role: str) -> None:
    """Rewrite the manifest entry of ROLE so that the (changed) copy verifies again."""
    path = pre / "manifest.json"
    doc = json.loads(path.read_text(encoding="utf-8"))
    data = (pre / role).read_bytes()
    for f in doc["files"]:
        if f["role"] == role:
            f["sha256"], f["size"] = hashlib.sha256(data).hexdigest(), len(data)
    path.write_text(json.dumps(doc, indent=1, sort_keys=True) + "\n", encoding="utf-8")


def test_b15_i2_rollback_refuses_a_copy_with_an_unlocked_host(lay):
    from installer_fixtures import FIX

    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    (lay.pre / "lock_registry").write_bytes((FIX / "registry.yaml").read_bytes())  # ALPHA UNLOCKED
    _reseal(lay.pre, "lock_registry")
    before = _state(lay)
    res = lay.installer(_rollback_args(lay))
    assert res.returncode == 3 and "UNLOCKED" in res.stderr, res.stderr
    assert ALPHA not in res.stderr
    assert _state(lay) == before


def _load_installer():
    import importlib.util

    spec = importlib.util.spec_from_file_location("msm_install_b15", INSTALLER)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_b15_i2_the_locked_check_runs_on_the_bytes_that_are_copied(lay, monkeypatch, capsys):
    """An unlock landing right after the registry was read must not reach the copy: the registry is read once
    and that read is both checked and copied."""
    from installer_fixtures import FIX

    inst = _load_installer()
    reg = lay.lock / "registry.yaml"
    unlocked = (FIX / "registry.yaml").read_bytes()
    real_read = inst.read

    def read(path):
        data = real_read(path)
        if os.path.realpath(path) == os.path.realpath(reg):
            reg.write_bytes(unlocked)  # a concurrent unlock right after this read
        return data

    monkeypatch.setattr(inst, "read", read)
    code = inst.main(
        [
            "--pre-switch-copy",
            str(lay.pre),
            "--config",
            str(lay.config),
            "--server-lock",
            str(lay.server_lock),
            "--server-registry",
            str(lay.server_registry),
        ]
    )
    if code == 0:
        from msm_inventory.parsers import lock_registry

        copy = lock_registry.parse((lay.pre / "lock_registry").read_text(encoding="utf-8"))
        assert {h.get("state") or "LOCKED" for h in copy.hosts} == {"LOCKED"}
    else:
        assert code == 3 and not lay.pre.exists()


def test_b15_i2_the_registry_is_read_under_the_lock_flock(lay, monkeypatch):
    import fcntl

    inst = _load_installer()
    monkeypatch.setattr(inst, "LOCK_TIMEOUT", 0.3)
    fd = os.open(lay.lock / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        code = inst.main(
            [
                "--pre-switch-copy",
                str(lay.pre),
                "--config",
                str(lay.config),
                "--server-lock",
                str(lay.server_lock),
                "--server-registry",
                str(lay.server_registry),
            ]
        )
    finally:
        os.close(fd)
    assert code == 1 and not lay.pre.exists()


def test_b15_i3_rollback_refuses_a_config_that_names_other_files(lay):
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    other = lay.tmp / "elsewhere-ssh-sudo"
    other.write_bytes((lay.live / "ssh-sudo").read_bytes())
    doc = lay.config_doc()
    doc["paths"]["ssh_sudo"] = str(other)
    lay.config.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    before = _state(lay)
    res = lay.installer(_rollback_args(lay))
    assert res.returncode == 3 and "pre-switch copy" in res.stderr, res.stderr
    assert _state(lay) == before
    assert other.read_bytes() == (lay.live / "ssh-sudo").read_bytes()


# ---------------------------------------------------------------- P2-D7 B5: post-switch lib upgrade + drop


def _post_switch(lay) -> None:
    """Installed, then the pre-switch copy dropped (the final switch): no --pre-switch exists any more."""
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    res = lay.installer(["--drop-pre-switch", str(lay.pre), "--config", str(lay.config)])
    assert res.returncode == 0, res.stderr
    assert not lay.pre.exists()


def _upgrade_args(lay) -> list[str]:
    return [
        "--upgrade-lib",
        "--prefix",
        str(lay.prefix),
        "--config",
        str(lay.config),
        "--lib",
        str(lay.lib),
        "--server-lock",
        str(lay.server_lock),
        "--server-registry",
        str(lay.server_registry),
    ]


def _age_the_lib(lay) -> bytes:
    """Make the installed lib differ from the checkout (an older release): one changed and one extra file."""
    old = b"# an older msm_inventory release\n"
    (lay.lib / "msm_inventory" / "survey_old_marker.py").write_bytes(old)
    gaps = lay.lib / "msm_inventory" / "gaps.py"
    gaps.write_bytes(gaps.read_bytes() + b"# old\n")
    return old


def _backups(lay) -> list[Path]:
    return sorted(p for p in lay.lib.parent.iterdir() if p.name.startswith(lay.lib.name + "-backup-"))


def test_p2d7_b5_drop_pre_switch_with_config_clears_pre_switch_dir(lay):
    doc = lay.config_doc()
    _post_switch(lay)
    after = lay.config_doc()
    assert after["pre_switch_dir"] is None
    assert {k: v for k, v in after.items() if k != "pre_switch_dir"} == {
        k: v for k, v in doc.items() if k != "pre_switch_dir"
    }


def test_p2d7_b5_drop_of_an_already_removed_copy_clears_the_stale_config_value(lay):
    assert lay.pre_switch_copy().returncode == 0
    assert lay.installer(["--drop-pre-switch", str(lay.pre)]).returncode == 0  # old form: config untouched
    assert lay.config_doc()["pre_switch_dir"] == str(lay.pre)
    assert lay.installer(["--drop-pre-switch", str(lay.pre)]).returncode == 3  # no config: nothing to do
    mode = stat.S_IMODE(os.stat(lay.config).st_mode)
    res = lay.installer(["--drop-pre-switch", str(lay.pre), "--config", str(lay.config)])
    assert res.returncode == 0, res.stderr
    assert lay.config_doc()["pre_switch_dir"] is None
    assert stat.S_IMODE(os.stat(lay.config).st_mode) == mode


def test_p2d7_b5_drop_leaves_a_config_that_names_another_copy(lay):
    assert lay.pre_switch_copy().returncode == 0
    doc = lay.config_doc()
    doc["pre_switch_dir"] = str(lay.tmp / "pre-switch" / "other")
    lay.config.write_text(json.dumps(doc, indent=1) + "\n", encoding="utf-8")
    res = lay.installer(["--drop-pre-switch", str(lay.pre), "--config", str(lay.config)])
    assert res.returncode == 0 and not lay.pre.exists()
    assert lay.config_doc() == doc


def test_p2d7_b5_upgrade_lib_after_the_switch_swaps_the_lib_and_keeps_a_backup(lay):
    _post_switch(lay)
    old = _age_the_lib(lay)
    codes = {h: lay.check(h).returncode for h in lay.hosts()}
    tools = {p: p.read_bytes() for p in lay.tools()}
    res = lay.installer(_upgrade_args(lay))
    assert res.returncode == 0, res.stderr
    src = REPO / "src" / "msm_inventory"
    for path in src.rglob("*.py"):
        assert (lay.lib / "msm_inventory" / path.relative_to(src)).read_bytes() == path.read_bytes(), path
    assert not (lay.lib / "msm_inventory" / "survey_old_marker.py").exists()
    [backup] = _backups(lay)
    assert stat.S_IMODE(os.stat(backup).st_mode) == 0o700
    assert (backup / "msm_inventory" / "survey_old_marker.py").read_bytes() == old
    assert {p: p.read_bytes() for p in lay.tools()} == tools  # the wrappers and cores are not touched
    assert {h: lay.check(h).returncode for h in lay.hosts()} == codes == dict.fromkeys(lay.hosts(), 3)
    res = run_tool("stub", [str(lay.prefix / "bin" / "inventory"), "--help"], {}, lay.tmp)
    assert res.returncode == 0 and "migration" in res.stdout, res.stderr


def test_p2d7_b5_a_second_upgrade_is_a_no_op_without_a_new_backup(lay):
    _post_switch(lay)
    _age_the_lib(lay)
    assert lay.installer(_upgrade_args(lay)).returncode == 0
    before = (lay.snapshot(), _backups(lay))
    res = lay.installer(_upgrade_args(lay))
    assert res.returncode == 0 and "already" in res.stdout, res.stderr
    assert (lay.snapshot(), _backups(lay)) == before


def test_p2d7_b5_upgrade_dry_run_changes_nothing(lay):
    _post_switch(lay)
    _age_the_lib(lay)
    lib_before = {p: p.read_bytes() for p in (lay.lib / "msm_inventory").rglob("*") if p.is_file()}
    res = lay.installer([*_upgrade_args(lay), "--dry-run"])
    assert res.returncode == 0 and "dry-run" in res.stdout, res.stderr
    assert {p: p.read_bytes() for p in (lay.lib / "msm_inventory").rglob("*") if p.is_file()} == lib_before
    assert _backups(lay) == []


@pytest.mark.parametrize("breakage", ["original-tool", "foreign-tool", "no-core"])
def test_p2d7_b5_upgrade_refuses_unless_the_tools_are_the_installed_wrappers(lay, breakage):
    _post_switch(lay)
    _age_the_lib(lay)
    if breakage == "original-tool":
        lay.server_lock.write_bytes((lay.bin / "server-lock-core").read_bytes())
    elif breakage == "foreign-tool":
        lay.server_registry.write_bytes(b"#!/bin/sh\necho omega\n")
    else:
        (lay.skill / "server-registry-core.py").unlink()
    lib_before = {p: p.read_bytes() for p in (lay.lib / "msm_inventory").rglob("*") if p.is_file()}
    res = lay.installer(_upgrade_args(lay))
    assert res.returncode == 3, res.stderr
    assert {p: p.read_bytes() for p in (lay.lib / "msm_inventory").rglob("*") if p.is_file()} == lib_before
    assert _backups(lay) == []


@pytest.mark.parametrize("drop", ["--prefix", "--config", "--lib", "--server-lock", "--server-registry"])
def test_p2d7_b5_upgrade_needs_every_argument(lay, drop):
    _post_switch(lay)
    args = _upgrade_args(lay)
    i = args.index(drop)
    assert lay.installer(args[:i] + args[i + 2 :]).returncode == 2


def test_p2d7_b5_upgrade_with_pre_switch_is_a_usage_error(lay):
    _post_switch(lay)
    assert lay.installer([*_upgrade_args(lay), "--pre-switch", str(lay.pre)]).returncode == 2


def test_p2d7_b5_upgrade_restores_the_backup_when_the_wrapper_answers_differently(lay, monkeypatch, capsys):
    _post_switch(lay)
    old = _age_the_lib(lay)
    inst = _load_installer()
    answers = iter([{"h": 3}, {"h": 0}])  # before the swap / after it
    monkeypatch.setattr(inst, "check_codes", lambda tool, hosts: next(answers))
    monkeypatch.setattr(inst, "install_venv", lambda prefix, lib: str(lay.prefix / "venv" / "bin" / "python"))
    code = inst.main(_upgrade_args(lay))
    assert code == 3
    assert (lay.lib / "msm_inventory" / "survey_old_marker.py").read_bytes() == old  # the old lib is back
    assert "restored" in capsys.readouterr().err


# ---------------------------------------------------------------- P2-D7 rework R2 / R3 / R4 (review of PR #7)


def _lib_state(lay) -> dict:
    return {
        str(p): p.read_bytes() for p in lay.lib.rglob("*") if p.is_file() and "__pycache__" not in p.parts
    }


def _sibling_state(lay) -> dict:
    return {
        n: (d / n).read_bytes()
        for d, n in ((lay.bin, "server-lock.msm.json"), (lay.skill, "server-registry.msm.json"))
    }


@pytest.mark.parametrize("wrong", ["config", "lib", "prefix"])
@pytest.mark.parametrize("dry_run", [False, True])
def test_r2_upgrade_refuses_paths_that_differ_from_the_installed_siblings(lay, wrong, dry_run):
    """--config, --lib and --prefix must be the installed ones (read from both sibling configs); a mismatch is
    exit 3 before anything is written - no second lib, no re-pointed sibling, no backup, no launcher."""
    _post_switch(lay)
    _age_the_lib(lay)
    other_config = lay.tmp / "other-config.json"
    other_config.write_bytes(lay.config.read_bytes())
    other = {"config": str(other_config), "lib": str(lay.tmp / "lib2"), "prefix": str(lay.tmp / "prefix2")}
    args = _upgrade_args(lay)
    args[args.index(f"--{wrong}") + 1] = other[wrong]
    before = (_lib_state(lay), _sibling_state(lay), (lay.prefix / "bin" / "inventory").read_bytes())
    res = lay.installer([*args, *(["--dry-run"] if dry_run else [])])
    assert res.returncode == 3, res.stdout + res.stderr
    assert "installed" in res.stderr and wrong in res.stderr
    assert (_lib_state(lay), _sibling_state(lay), (lay.prefix / "bin" / "inventory").read_bytes()) == before
    assert _backups(lay) == [] and not (lay.tmp / "lib2").exists() and not (lay.tmp / "prefix2").exists()


@pytest.mark.parametrize("sibling", ["server-lock.msm.json", "server-registry.msm.json"])
def test_r2_upgrade_refuses_without_a_readable_sibling_config(lay, sibling):
    _post_switch(lay)
    _age_the_lib(lay)
    path = (lay.bin if sibling.startswith("server-lock") else lay.skill) / sibling
    path.write_text("{not json", encoding="utf-8")
    before = _lib_state(lay)
    res = lay.installer(_upgrade_args(lay))
    assert res.returncode == 3, res.stderr
    assert _lib_state(lay) == before and _backups(lay) == []


def test_r2_upgrade_refuses_when_the_installed_lib_is_missing(lay):
    import shutil

    _post_switch(lay)
    shutil.rmtree(lay.lib / "msm_inventory")
    res = lay.installer(_upgrade_args(lay))
    assert res.returncode == 3, res.stderr
    assert not (lay.lib / "msm_inventory").exists() and _backups(lay) == []


def _broken_src(lay) -> Path:
    """A copy of this checkout's src whose msm_inventory does not import (cli.py raises)."""
    import shutil

    src = lay.tmp / "broken-src"
    shutil.copytree(REPO / "src", src, ignore=shutil.ignore_patterns("__pycache__"))
    cli = src / "msm_inventory" / "cli.py"
    cli.write_text(
        "raise ImportError('broken release')\n" + cli.read_text(encoding="utf-8"), encoding="utf-8"
    )
    return src


def test_r3_a_new_lib_that_does_not_import_is_rolled_back(lay, monkeypatch, capsys):
    """The post-swap check runs the installed `inventory --help` (it imports the new lib); a failure puts the
    old lib back from the backup and is exit 3."""
    _post_switch(lay)
    old = _age_the_lib(lay)
    before = _lib_state(lay)
    inst = _load_installer()
    monkeypatch.setattr(inst, "SRC", str(_broken_src(lay)))
    monkeypatch.setenv("PYTHONPATH", str(REPO / "src"))  # must not mask the installed lib in the smoke test
    code = inst.main(_upgrade_args(lay))
    err = capsys.readouterr().err
    assert code == 3, err
    assert "inventory --help" in err and "restored" in err
    assert (lay.lib / "msm_inventory" / "survey_old_marker.py").read_bytes() == old
    assert _lib_state(lay) == before


def test_r3_an_exception_after_the_swap_restores_the_old_lib(lay, monkeypatch, capsys):
    _post_switch(lay)
    _age_the_lib(lay)
    before = _lib_state(lay)
    inst = _load_installer()
    calls = []
    real = inst.check_codes

    def check_codes(tool, hosts):
        calls.append(tool)
        if len(calls) == 2:
            raise OSError(5, "Input/output error", tool)
        return real(tool, hosts)

    monkeypatch.setattr(inst, "check_codes", check_codes)
    code = inst.main(_upgrade_args(lay))
    assert code != 0 and len(calls) == 2
    assert _lib_state(lay) == before
    assert "restored" in capsys.readouterr().err


def test_r3_the_venv_is_prepared_before_the_swap(lay, monkeypatch):
    """A venv / PyYAML failure stops the upgrade before the lib is touched (no backup, no swap)."""
    _post_switch(lay)
    _age_the_lib(lay)
    before = _lib_state(lay)
    inst = _load_installer()

    def install_venv(prefix, lib):
        raise inst.Stop(inst.EXIT_ERROR, "PyYAML is missing in the venv")

    monkeypatch.setattr(inst, "install_venv", install_venv)
    assert inst.main(_upgrade_args(lay)) == 1
    assert _lib_state(lay) == before and _backups(lay) == []


def test_r4_the_package_exists_at_every_rename_and_the_lock_is_held(lay, monkeypatch):
    """The swap is one atomic exchange of the package directories, under the lock-dir flock: no rename may
    leave L/msm_inventory without its __init__.py, and a concurrent lockops caller cannot take the flock."""
    import fcntl

    _post_switch(lay)
    _age_the_lib(lay)
    inst = _load_installer()
    init = lay.lib / "msm_inventory" / "__init__.py"
    seen = []

    def probe():
        fd = os.open(lay.lock / ".lock", os.O_RDWR | os.O_CREAT, 0o600)
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            held = False
        except BlockingIOError:
            held = True
        finally:
            os.close(fd)
        seen.append((init.is_file(), held))

    real_replace, real_exchange = inst.os.replace, inst.exchange

    def replace(a, b, *rest, **kw):
        real_replace(a, b, *rest, **kw)
        if "msm_inventory" in os.path.basename(str(a)) + os.path.basename(str(b)):
            probe()

    def exchange(a, b):
        real_exchange(a, b)
        probe()

    monkeypatch.setattr(inst.os, "replace", replace)
    monkeypatch.setattr(inst, "exchange", exchange)
    assert inst.main(_upgrade_args(lay)) == 0
    assert seen and all(ok for ok, _held in seen), seen
    assert all(held for _ok, held in seen), seen
    assert not (lay.lib / "msm_inventory" / "survey_old_marker.py").exists()


def test_r4_exchange_swaps_two_directories_atomically(tmp_path):
    inst = _load_installer()
    a, b = tmp_path / "a", tmp_path / "b"
    a.mkdir()
    b.mkdir()
    (a / "A").write_text("a", encoding="utf-8")
    (b / "B").write_text("b", encoding="utf-8")
    inst.exchange(str(a), str(b))
    assert [p.name for p in a.iterdir()] == ["B"] and [p.name for p in b.iterdir()] == ["A"]
