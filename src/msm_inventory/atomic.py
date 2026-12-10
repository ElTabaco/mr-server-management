"""Atomic artifact write with backup (plan 1.8). Stdlib only.

write(): resolve the target, refuse symlink/non-regular targets and live paths
(safety.check_write_target), no-op when the content is identical, tmp file in the same dir -> owner, mode ->
write all + fsync -> backup of the old content to state_dir/backups/<artifact>/ (backups/ and <artifact>/
0700 - an existing backups/ is tightened, a missing state_dir is created 0700 -, files 0600,
keep N >= 1; rotation deletes only our own backup files in that dir) -> os.replace -> fsync the dir.
Any failure before os.replace leaves the target untouched.
"""

from __future__ import annotations

import contextlib
import os
import re
import stat
import tempfile
from datetime import UTC, datetime
from pathlib import Path

from msm_inventory import safety
from msm_inventory.validate import NAME_RE

__all__ = ["AtomicWriteError", "write"]

_BACKUP_RE = re.compile(r"(\d{6})-\d{8}T\d{6}\.\d{6}Z\.bak")


class AtomicWriteError(RuntimeError):
    """The target or the backup location was refused."""


def _fsync_dir(path: str) -> None:
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _private_dir(path: str) -> None:
    """mkdir 0700 (makedirs would create an intermediate dir with the umask's mode, e.g. 0755); a symlink or a
    non-directory is refused."""
    os.makedirs(path, mode=0o700, exist_ok=True)
    if os.path.islink(path) or not os.path.isdir(path):
        raise AtomicWriteError("backup dir is not a plain directory")


def _backup_dir(state_dir: str | os.PathLike, artifact: str) -> str:
    if not isinstance(artifact, str) or not NAME_RE.fullmatch(artifact):
        raise AtomicWriteError("artifact name must match ^[a-z0-9][a-z0-9._-]{0,62}$")
    state = os.fspath(state_dir)
    root = os.path.realpath(os.path.join(state, "backups"))
    bdir = os.path.join(root, artifact)
    if os.path.dirname(bdir) != root:
        raise AtomicWriteError("backup dir escapes state_dir/backups")
    safety.check_write_target(bdir)
    if not os.path.isdir(state):  # a missing state_dir is created 0700; an existing one is the owner's
        os.makedirs(state, mode=0o700, exist_ok=True)
        os.chmod(state, 0o700)
    safety.check_write_target(root)
    _private_dir(root)
    os.chmod(root, 0o700)  # docs: state_dir/backups and every backups/<artifact>/ are 0700 (G14 follow-up)
    _private_dir(bdir)
    os.chmod(bdir, 0o700)
    return bdir


def _write_all(fd: int, data: bytes) -> None:
    view = memoryview(data)
    while view:
        view = view[os.write(fd, view) :]


def _backup(old: bytes, bdir: str, keep: int) -> None:
    ours = sorted((int(m.group(1)), name) for name in os.listdir(bdir) if (m := _BACKUP_RE.fullmatch(name)))
    seq = (ours[-1][0] + 1) if ours else 1
    name = f"{seq:06d}-{datetime.now(UTC):%Y%m%dT%H%M%S.%fZ}.bak"
    fd = os.open(os.path.join(bdir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        _write_all(fd, old)
        os.fsync(fd)
    finally:
        os.close(fd)
    ours.append((seq, name))
    for _, stale in ours[: max(0, len(ours) - keep)]:
        path = os.path.join(bdir, stale)
        if os.path.isfile(path) and not os.path.islink(path):
            os.unlink(path)
    _fsync_dir(bdir)


def write(
    target: str | os.PathLike,
    data: bytes | str,
    *,
    state_dir: str | os.PathLike | None,
    artifact: str,
    live: bool = False,
    backup: bool = True,
    keep: int = 10,
    new_mode: int = 0o600,
) -> str:
    """Write DATA to TARGET atomically. Returns 'written' or 'unchanged'."""
    if isinstance(data, str):
        content = data.encode("utf-8")
    elif isinstance(data, bytes | bytearray | memoryview):
        content = bytes(data)
    else:
        raise TypeError("data must be str or bytes")
    if not isinstance(keep, int) or isinstance(keep, bool) or keep < 1:
        raise ValueError("keep must be an integer >= 1 (the backup just written is never rotated away)")
    path = os.fspath(target)
    if os.path.islink(path):
        raise AtomicWriteError("target is a symlink")
    real = os.path.realpath(path)
    safety.check_write_target(path, live=live)
    safety.check_write_target(real, live=live)
    exists = os.path.lexists(real)
    old: bytes | None = None
    st = None
    if exists:
        st = os.lstat(real)
        if not stat.S_ISREG(st.st_mode):
            raise AtomicWriteError("target is not a regular file")
        old = Path(real).read_bytes()
        if old == content:
            return "unchanged"
    bdir = None
    if backup and old is not None:
        if state_dir is None:
            raise AtomicWriteError("state_dir is required for a backup")
        bdir = _backup_dir(state_dir, artifact)
    elif backup and not NAME_RE.fullmatch(artifact or ""):
        raise AtomicWriteError("artifact name must match ^[a-z0-9][a-z0-9._-]{0,62}$")

    directory = os.path.dirname(real)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(real)}.", suffix=".tmp", dir=directory)
    try:
        try:
            # owner first (chown clears setuid/setgid), then mode, then data + fsync, so the metadata is part
            # of what is synced (r7)
            if st is not None:
                if (st.st_uid, st.st_gid) != (os.fstat(fd).st_uid, os.fstat(fd).st_gid):
                    os.fchown(fd, st.st_uid, st.st_gid)
                os.fchmod(fd, stat.S_IMODE(st.st_mode))
            else:
                os.fchmod(fd, new_mode)
            _write_all(fd, content)
            os.fsync(fd)
        finally:
            os.close(fd)
        if bdir is not None and old is not None:
            _backup(old, bdir, keep)
        os.replace(tmp, real)
    except BaseException:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(tmp)
        raise
    _fsync_dir(directory)
    return "written"
