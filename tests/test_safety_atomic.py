"""T25: safety.py (live-path guard, pure is_blocked) + atomic.py (plan 1.8, 1.10).

The pytest process runs with the in-process guard in forbid mode (conftest). Live paths are simulated with
MSM_EXTRA_LIVE_PATHS entries under tmp_path; no real live file is opened, stat'ed or hashed here.
"""

import os
import stat
from pathlib import Path

import pytest

from msm_inventory import atomic, safety

R = os.O_RDONLY
W = os.O_WRONLY | os.O_CREAT | os.O_TRUNC


# ---------------------------------------------------------------- is_blocked (pure)


@pytest.mark.parametrize(
    "path", ["/opt/data/bin/server-lock", "/opt/data/bin/ssh-sudo", "/opt/data/server-lock/registry.yaml"]
)
def test_forbid_mode_allows_reads_of_bin_and_live_registry(path):
    assert not safety.is_blocked(path, R, True)
    assert not safety.is_blocked(path, "rb", True)


@pytest.mark.parametrize(
    "path", ["/opt/data/bin/server-lock", "/opt/data/server-lock/registry.yaml", "/opt/data/bin/new-file"]
)
@pytest.mark.parametrize("flags", [W, os.O_RDWR, os.O_RDONLY | os.O_CREAT, os.O_APPEND, "w", "a", "r+", "x"])
def test_forbid_mode_blocks_writes_to_bin_and_live_registry(path, flags):
    assert safety.is_blocked(path, flags, True)


@pytest.mark.parametrize(
    "path",
    [
        "/opt/data/bin/hermes_secrets.py",
        "/opt/data/.env",
        "/opt/hermes-secrets/ssh/config",
        "/opt/data/server-lock/audit.log",
        "/opt/data/server-lock/.lock",
        "/obsidian-vault/Projects/Server-Groups.md",
        "/opt/data/projects/local-llm-optimization/registry/servers.yaml",
        "/opt/data/skills/mlops/server-godfather/scripts/server-registry.py",
        "/tmp/anywhere/hermes_secrets.py",
    ],
)
def test_forbid_mode_blocks_reads_of_secret_store_and_other_live_files(path):
    assert safety.is_blocked(path, R, True)


def test_os_replace_onto_live_targets_is_blocked():
    for path in ("/opt/data/bin/server-lock", "/opt/data/server-lock/registry.yaml"):
        assert safety.is_blocked(path, safety.WRITE, True)
        assert safety.is_blocked(path, safety.WRITE, False)


def test_non_forbid_mode_blocks_only_writes():
    assert not safety.is_blocked("/opt/data/server-lock/audit.log", R, False)
    assert safety.is_blocked("/opt/data/server-lock/audit.log", W, False)
    assert safety.is_blocked("/opt/hermes-secrets/ssh/config", "w", False)


def test_non_live_paths_are_never_blocked(tmp_path):
    for forbid in (True, False):
        assert not safety.is_blocked(str(tmp_path / "x"), W, forbid)
        assert not safety.is_blocked("/opt/data/binary/x", W, forbid)  # prefix match is per path segment


def test_extra_live_paths_extend_the_list_only(tmp_path):
    extra = tmp_path / "extra-live"
    env = {"MSM_EXTRA_LIVE_PATHS": f"{extra}{os.pathsep}"}
    assert safety.is_blocked(str(extra), R, True, env=env)
    assert safety.is_blocked(str(extra / "sub"), W, False, env=env)
    assert not safety.is_blocked(str(extra), R, False, env=env)
    assert safety.is_blocked("/opt/data/bin/x", W, False, env=env)


# ------------------------------------------------------ in-process audit hook (installed by conftest)


@pytest.fixture
def live_target(tmp_path, monkeypatch):
    target = tmp_path / "live" / "registry.yaml"
    target.parent.mkdir()
    target.write_text("original\n")
    target.chmod(0o640)
    monkeypatch.setenv("MSM_EXTRA_LIVE_PATHS", str(tmp_path / "live"))
    return target


def test_conftest_installed_the_guard_in_forbid_mode():
    assert safety.guard_installed() == "forbid"


def test_in_process_open_of_live_path_is_refused(live_target):
    for mode in ("w", "a", "r"):
        with pytest.raises(safety.LiveWriteBlocked):
            open(live_target, mode)  # noqa: SIM115
    with pytest.raises(safety.LiveWriteBlocked):
        os.open(live_target, os.O_WRONLY)
    monkey_bytes = os.fsencode(live_target)
    with pytest.raises(safety.LiveWriteBlocked):
        open(monkey_bytes, "w")  # noqa: SIM115


def test_in_process_rename_remove_and_friends_are_refused(live_target, tmp_path):
    src = tmp_path / "src.txt"
    src.write_text("new\n")
    calls = [
        lambda: os.replace(src, live_target),  # target in args[1]
        lambda: os.rename(live_target, tmp_path / "moved"),  # source in args[0]
        lambda: os.remove(live_target),
        lambda: os.chmod(live_target, 0o600),
        lambda: os.truncate(live_target, 0),
        lambda: os.symlink(live_target, tmp_path / "ln"),
        lambda: os.link(live_target, tmp_path / "hl"),
        lambda: os.mkdir(live_target.parent / "d"),
        lambda: os.rmdir(live_target.parent),
    ]
    for call in calls:
        with pytest.raises(safety.LiveWriteBlocked):
            call()
    import shutil

    for call in (
        lambda: shutil.copyfile(src, live_target),
        lambda: shutil.move(live_target, tmp_path / "m"),
        lambda: shutil.rmtree(live_target.parent),
        lambda: shutil.copytree(live_target.parent, tmp_path / "copy"),
    ):
        with pytest.raises(safety.LiveWriteBlocked):
            call()
    st = os.stat(live_target)
    assert st.st_size == len("original\n") and stat.S_IMODE(st.st_mode) == 0o640


def test_symlink_to_live_path_is_resolved(live_target, tmp_path, monkeypatch):
    extra = os.environ["MSM_EXTRA_LIVE_PATHS"]
    monkeypatch.delenv("MSM_EXTRA_LIVE_PATHS")
    os.symlink(live_target.parent, tmp_path / "dirlink")  # made while the dir was not yet "live"
    monkeypatch.setenv("MSM_EXTRA_LIVE_PATHS", extra)
    with pytest.raises(safety.LiveWriteBlocked):
        open(tmp_path / "dirlink" / "registry.yaml", "w")  # noqa: SIM115
    assert live_target.stat().st_size == len("original\n")


def test_planted_hermes_secrets_open_raises(tmp_path):
    planted = tmp_path / "hermes_secrets.py"
    with pytest.raises(safety.LiveWriteBlocked):
        planted.write_text("x")
    assert not planted.exists()


# ---------------------------------------------------------------- atomic.write


@pytest.fixture
def state(tmp_path):
    return tmp_path / "state"


def test_atomic_write_creates_then_replaces_and_keeps_mode(tmp_path, state):
    target = tmp_path / "out" / "config"
    target.parent.mkdir()
    assert atomic.write(target, "one\n", state_dir=state, artifact="ssh_config") == "written"
    assert stat.S_IMODE(target.stat().st_mode) == 0o600
    target.chmod(0o640)
    assert atomic.write(target, "two\n", state_dir=state, artifact="ssh_config") == "written"
    assert target.read_text() == "two\n"
    assert stat.S_IMODE(target.stat().st_mode) == 0o640
    assert [p.name for p in target.parent.iterdir()] == ["config"]  # no tmp leftovers


def test_atomic_write_unchanged_is_a_noop(tmp_path, state):
    target = tmp_path / "f"
    atomic.write(target, b"same", state_dir=state, artifact="a")
    before = target.stat()
    assert atomic.write(target, b"same", state_dir=state, artifact="a") == "unchanged"
    after = target.stat()
    assert (before.st_ino, before.st_mtime_ns) == (after.st_ino, after.st_mtime_ns)
    assert not (state / "backups" / "a").exists() or list((state / "backups" / "a").iterdir()) == []


def test_atomic_write_refuses_symlink_and_non_regular_targets(tmp_path, state):
    real = tmp_path / "real"
    real.write_text("keep")
    link = tmp_path / "link"
    link.symlink_to(real)
    with pytest.raises(atomic.AtomicWriteError):
        atomic.write(link, "x", state_dir=state, artifact="a")
    assert real.read_text() == "keep" and link.is_symlink()
    with pytest.raises(atomic.AtomicWriteError):
        atomic.write(tmp_path, "x", state_dir=state, artifact="a")


def test_atomic_write_refuses_live_target_before_the_file_changes(live_target, state):
    for live in (False, True):  # forbid mode (test guard) refuses even live=True
        with pytest.raises(safety.LiveWriteBlocked):
            atomic.write(live_target, "evil\n", state_dir=state, artifact="lock_registry", live=live)
    assert live_target.stat().st_size == len("original\n")
    assert sorted(p.name for p in live_target.parent.iterdir()) == ["registry.yaml"]


def test_atomic_write_refuses_live_without_flag_when_guard_is_not_in_forbid_mode(
    monkeypatch, tmp_path, state
):
    monkeypatch.setattr(safety, "forbid_mode", lambda: False)
    target = tmp_path / "x"
    monkeypatch.setenv("MSM_EXTRA_LIVE_PATHS", str(target))
    with pytest.raises(safety.LiveWriteBlocked):
        atomic.write(target, "x", state_dir=state, artifact="a")
    assert not target.exists()


def test_os_replace_failure_leaves_target_intact(tmp_path, state, monkeypatch):
    target = tmp_path / "f"
    target.write_text("old\n")

    def boom(src, dst):
        raise OSError("replace failed")

    monkeypatch.setattr(atomic.os, "replace", boom)
    with pytest.raises(OSError, match="replace failed"):
        atomic.write(target, "new\n", state_dir=state, artifact="a")
    assert target.read_text() == "old\n"
    assert [p.name for p in tmp_path.iterdir() if p.name != "state"] == ["f"]


def test_atomic_write_fsyncs_file_and_directory(tmp_path, state, monkeypatch):
    kinds = []
    real_fsync = os.fsync

    def spy(fd):
        kinds.append("dir" if stat.S_ISDIR(os.fstat(fd).st_mode) else "file")
        return real_fsync(fd)

    monkeypatch.setattr(atomic.os, "fsync", spy)
    target = tmp_path / "f"
    target.write_text("old")
    atomic.write(target, "new", state_dir=state, artifact="a")
    assert "file" in kinds and kinds[-1] == "dir"


def test_backups_are_0600_in_0700_and_rotation_keeps_10_inside_its_dir_only(tmp_path, state):
    sibling = state / "backups" / "other"
    sibling.mkdir(parents=True)
    old = sibling / "000001-20000101T000000.000000Z.bak"
    old.write_text("older than everything")
    outside = state / "000001-20000101T000000.000000Z.bak"
    outside.write_text("outside")
    snapshot = {p: p.read_bytes() for p in (old, outside)}
    target = tmp_path / "f"
    for i in range(13):  # 1 create + 12 replacing writes -> 12 backups made, 10 kept
        atomic.write(target, f"v{i}\n", state_dir=state, artifact="ssh_config")
    bdir = state / "backups" / "ssh_config"
    files = sorted(bdir.iterdir())
    assert len(files) == 10
    assert stat.S_IMODE(bdir.stat().st_mode) == 0o700
    assert all(stat.S_IMODE(f.stat().st_mode) == 0o600 for f in files)
    assert files[-1].read_text() == "v11\n" and files[0].read_text() == "v2\n"
    assert {p: p.read_bytes() for p in (old, outside)} == snapshot


def test_rotation_ignores_foreign_files_in_the_backup_dir(tmp_path, state):
    bdir = state / "backups" / "a"
    bdir.mkdir(parents=True)
    foreign = bdir / "notes.txt"
    foreign.write_text("keep me")
    target = tmp_path / "f"
    for i in range(13):
        atomic.write(target, f"{i}", state_dir=state, artifact="a", keep=2)
    assert foreign.read_text() == "keep me"
    assert len([p for p in bdir.iterdir() if p.suffix == ".bak"]) == 2


@pytest.mark.parametrize("artifact", ["../escape", "a/b", "", ".hidden", "UP"])
def test_artifact_name_cannot_escape_the_backup_root(tmp_path, state, artifact):
    target = tmp_path / "f"
    target.write_text("old")
    with pytest.raises(atomic.AtomicWriteError):
        atomic.write(target, "new", state_dir=state, artifact=artifact)
    assert target.read_text() == "old"


def test_backup_false_writes_without_backup(tmp_path, state):
    target = tmp_path / "f"
    target.write_text("old")
    assert atomic.write(target, "new", state_dir=None, artifact="a", backup=False) == "written"
    assert not state.exists()


def test_conftest_neither_reads_nor_hashes_any_live_file():
    # e7: conftest only installs the guard and probes children; it never names, opens or hashes a live path
    src = (Path(__file__).resolve().parent / "conftest.py").read_text(encoding="utf-8")
    assert "hashlib" not in src and "open(" not in src and "read_" not in src
    for live in safety.LIVE_FILES + safety.LIVE_PREFIXES + ("/obsidian-vault", "/opt/data/projects"):
        assert live not in src
