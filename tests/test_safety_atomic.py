"""T25: safety.py (live-path guard, pure is_blocked) + atomic.py (plan 1.8, 1.10).

The pytest process runs with the in-process guard in forbid mode (conftest). Live paths are simulated with
MSM_EXTRA_LIVE_PATHS entries under tmp_path; no real live file is opened, stat'ed or hashed here.
"""

import os
import stat
import sys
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


@pytest.fixture
def umask_022():
    old = os.umask(0o022)
    try:
        yield
    finally:
        os.umask(old)


def test_the_backup_root_and_a_new_state_dir_are_created_0700(tmp_path, state, umask_022):
    """G14 follow-up: state_dir/backups was created by makedirs as an intermediate dir (umask -> 0755)."""
    target = tmp_path / "f"
    target.write_text("old")
    atomic.write(target, "new", state_dir=state, artifact="server_groups")
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    assert stat.S_IMODE((state / "backups").stat().st_mode) == 0o700
    assert stat.S_IMODE((state / "backups" / "server_groups").stat().st_mode) == 0o700


def test_an_existing_0755_backup_root_is_tightened_on_the_next_backup(tmp_path, state, umask_022):
    (state / "backups").mkdir(parents=True, mode=0o755)
    state.chmod(0o750)
    target = tmp_path / "f"
    target.write_text("old")
    atomic.write(target, "new", state_dir=state, artifact="ssh_config")
    assert stat.S_IMODE((state / "backups").stat().st_mode) == 0o700
    assert stat.S_IMODE(state.stat().st_mode) == 0o750  # an existing state_dir is the owner's: left alone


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


# ---------------------------------------------------------------- B2 rework: dir_fd, ancestors, more events


def test_dir_fd_relative_operations_resolve_to_the_live_path(live_target, tmp_path):
    (tmp_path / "sub").mkdir()
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    sub = os.open(tmp_path / "sub", os.O_RDONLY | os.O_DIRECTORY)
    rel = "live/registry.yaml"
    calls = [
        lambda: os.open(rel, os.O_WRONLY | os.O_TRUNC, dir_fd=fd),
        lambda: os.open("../" + rel, os.O_WRONLY | os.O_TRUNC, dir_fd=sub),
        lambda: os.open(rel, os.O_RDONLY, dir_fd=fd),  # forbid mode: extra live paths are read-blocked too
        lambda: os.remove(rel, dir_fd=fd),
        lambda: os.rename(rel, "moved", src_dir_fd=fd, dst_dir_fd=fd),
        lambda: os.rename("x", "../" + rel, src_dir_fd=sub, dst_dir_fd=sub),
        lambda: os.chmod(rel, 0o600, dir_fd=fd),
        lambda: os.chown(rel, -1, -1, dir_fd=fd),
        lambda: os.utime(rel, dir_fd=fd),
        lambda: os.mkdir("live/d", dir_fd=fd),
        lambda: os.rmdir("live", dir_fd=fd),
        lambda: os.link(rel, "hl", src_dir_fd=fd, dst_dir_fd=fd),
        lambda: os.symlink("anything", "live/ln", dir_fd=fd),
    ]
    try:
        for i, call in enumerate(calls):
            with pytest.raises(safety.LiveWriteBlocked):
                call()
                pytest.fail(f"call {i} was not blocked")
    finally:
        os.close(fd)
        os.close(sub)
    st = os.stat(live_target)
    assert st.st_size == len("original\n") and stat.S_IMODE(st.st_mode) == 0o640


def test_a_dir_fd_of_a_live_directory_cannot_be_obtained(live_target):
    with pytest.raises(safety.LiveWriteBlocked):
        os.open(live_target.parent, os.O_RDONLY | os.O_DIRECTORY)


def test_an_unresolvable_dir_fd_fails_closed(tmp_path, monkeypatch):
    fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        monkeypatch.setattr(safety, "_fd_path", lambda fd: None)
        with pytest.raises(safety.LiveWriteBlocked):
            os.remove("whatever", dir_fd=fd)
    finally:
        os.close(fd)


def test_ancestors_of_a_live_path_cannot_be_removed_moved_or_chmodded(live_target, tmp_path):
    import shutil

    outside = tmp_path.parent / (tmp_path.name + "-moved")
    calls = [
        lambda: shutil.rmtree(tmp_path),
        lambda: os.rename(tmp_path, outside),
        lambda: os.chmod(tmp_path, 0o700),
        lambda: os.chown(tmp_path, -1, -1),
        lambda: os.rmdir(tmp_path),
        lambda: shutil.move(tmp_path, outside),
        lambda: shutil.copytree(tmp_path / "sub-src", tmp_path),
    ]
    (tmp_path / "sub-src").mkdir()
    for i, call in enumerate(calls):
        with pytest.raises(safety.LiveWriteBlocked):
            call()
            pytest.fail(f"call {i} was not blocked")
    assert os.stat(live_target).st_size == len("original\n") and not outside.exists()


def test_contains_live_is_a_pure_ancestor_check(tmp_path):
    env = {"MSM_EXTRA_LIVE_PATHS": str(tmp_path / "a" / "b")}
    assert safety.contains_live(str(tmp_path), env=env)
    assert safety.contains_live(str(tmp_path / "a"), env=env)
    assert safety.contains_live("/opt/data", env={})
    assert safety.contains_live("/", env={})
    assert not safety.contains_live(str(tmp_path / "c"), env=env)
    assert not safety.contains_live("/opt/data/cache", env={})


def test_more_write_ish_events_are_refused(live_target, tmp_path):
    import sqlite3

    calls = [
        lambda: os.utime(live_target),
        lambda: os.setxattr(live_target, "user.x", b"1"),
        lambda: os.removexattr(live_target, "user.x"),
        lambda: sqlite3.connect(live_target),
    ]
    for i, call in enumerate(calls):
        with pytest.raises(safety.LiveWriteBlocked):
            call()
            pytest.fail(f"call {i} was not blocked")


def test_fd_valued_paths_are_resolved(tmp_path, monkeypatch):
    f = tmp_path / "later-live"
    f.write_text("x")
    fd = os.open(f, os.O_RDONLY)
    try:
        monkeypatch.setenv("MSM_EXTRA_LIVE_PATHS", str(f))
        with pytest.raises(safety.LiveWriteBlocked):
            os.chmod(fd, 0o600)
        with pytest.raises(safety.LiveWriteBlocked):
            os.truncate(fd, 0)
    finally:
        os.close(fd)
    assert os.stat(f).st_size == 1


@pytest.mark.parametrize(
    "argv",
    [
        ["/opt/data/bin/server-lock", "check", "h"],
        ["cat", "/opt/hermes-secrets/ssh/config"],
        ["tool", "--file=/opt/hermes-secrets/ssh/config"],
        ["tool", "../../../../../../../../opt/hermes-secrets/ssh/config"],
    ],
)
def test_spawns_with_a_live_argument_are_refused_in_forbid_mode(argv):
    with pytest.raises(safety.LiveWriteBlocked):
        sys.audit("subprocess.Popen", argv[0], argv, None, None)
    with pytest.raises(safety.LiveWriteBlocked):
        sys.audit("os.posix_spawn", argv[0], argv, None)


def test_a_bare_command_resolving_to_a_live_executable_is_refused(tmp_path):
    with pytest.raises(safety.LiveWriteBlocked):
        sys.audit(
            "subprocess.Popen", "server-lock", ["server-lock", "check"], None, {"PATH": "/opt/data/bin"}
        )
    with pytest.raises(safety.LiveWriteBlocked):
        sys.audit("os.system", "server-lock check h; cat /opt/hermes-secrets/ssh/config")
    sys.audit("subprocess.Popen", "true", ["true"], str(tmp_path), {"PATH": "/usr/bin:/bin"})  # harmless


def test_a_bare_command_on_a_live_path_is_refused_even_where_the_file_does_not_exist(tmp_path, monkeypatch):
    """T56 CI round 2: on a runner the live tool is absent, so shutil.which() finds nothing; the guard must
    decide by path, not by the file's existence on this machine."""
    live_bin = tmp_path / "livebin"
    live_bin.mkdir()
    monkeypatch.setenv("MSM_EXTRA_LIVE_PATHS", str(live_bin / "absent-tool"))
    assert not (live_bin / "absent-tool").exists()
    with pytest.raises(safety.LiveWriteBlocked):
        sys.audit("subprocess.Popen", "absent-tool", ["absent-tool"], str(tmp_path), {"PATH": str(live_bin)})
    sys.audit(
        "subprocess.Popen", "other-tool", ["other-tool"], str(tmp_path), {"PATH": str(live_bin)}
    )  # not live


def test_leading_double_slash_is_normalised():
    assert safety.is_live("//opt/hermes-secrets/ssh/config")
    assert safety.is_blocked("//opt/hermes-secrets/ssh/config", os.O_WRONLY, False)


# ---------------------------------------------------------------- B2 rework: atomic.write details (r7)


@pytest.mark.parametrize("keep", [0, -1])
def test_atomic_write_refuses_a_keep_below_one(tmp_path, state, keep):
    with pytest.raises(ValueError, match="keep"):
        atomic.write(tmp_path / "t", "x", state_dir=state, artifact="a", keep=keep)


@pytest.mark.parametrize("data", [5, None, ["x"]])
def test_atomic_write_refuses_non_text_data(tmp_path, state, data):
    with pytest.raises(TypeError):
        atomic.write(tmp_path / "t", data, state_dir=state, artifact="a")
    assert not (tmp_path / "t").exists()


def test_atomic_write_loops_on_short_writes(tmp_path, state, monkeypatch):
    real_write = os.write
    monkeypatch.setattr(atomic.os, "write", lambda fd, b: real_write(fd, bytes(b)[:3]))
    target = tmp_path / "t"
    target.write_text("old\n")
    atomic.write(target, "0123456789" * 5, state_dir=state, artifact="a")
    assert target.read_text() == "0123456789" * 5
    backups = list((Path(state) / "backups" / "a").iterdir())
    assert [b.read_text() for b in backups] == ["old\n"]


def test_atomic_write_sets_mode_before_writing_and_syncing(tmp_path, state, monkeypatch):
    order = []
    for name in ("fchmod", "write", "fsync"):
        real = getattr(os, name)

        def spy(*a, _real=real, _name=name):
            order.append(_name)
            return _real(*a)

        monkeypatch.setattr(atomic.os, name, spy)
    atomic.write(tmp_path / "t", "x", state_dir=state, artifact="a", backup=False)
    assert order.index("fchmod") < order.index("write") < order.index("fsync")
