#!/usr/bin/python3
"""Installer of the mr-server-management switch (plan 1.16, 3 G14 + Unswitch; s1, A1, c2-e3, c3-a1; T60).
Stdlib only. NO defaults: every path is an argument. Exit 0 ok, 1 error, 2 usage, 3 refused / verification
failed (nothing changed), 4 API offline during --rollback (switched not reset).

--pre-switch-copy DIR --config C --server-lock T --server-registry R
    DIR (must not exist) 0700 gets the 5 artifacts named by C (ssh_config, ssh_sudo, <lock_dir>/registry.yaml,
    llm_registry, server_groups) and both original tools, each 0600 + fsync, named by role, plus manifest.json
    {files: [{role, path, sha256, size, mode, uid, gid}]}; every copy is re-hashed against the manifest.
    Refused (3) when DIR exists, a source is missing, a tool is already a wrapper, or a registry host is
    UNLOCKED (the copy is all-LOCKED, so restoring it can only lock).
--prefix P --config C --lib L --pre-switch DIR [--dry-run]
    Needs a verified DIR (the copy IS the originals' backup). L/msm_inventory (copy of this checkout's
    package), P/venv (--without-pip --system-site-packages, msm-lib.pth -> L), P/bin/inventory (sets
    MSM_CONFIG=C), the sibling configs <tool dir>/server-lock.msm.json and server-registry.msm.json
    {msm_config: C, lib_dir: L}; then per tool: `cp -p` original -> core (server-lock-core,
    server-registry-core.py), for server-lock `check HOST` exit codes of the core == the original for every
    registry host, then an atomic os.replace of the wrapper over the tool (its mode kept) - an executable
    server-lock at every instant; the wrapper's check codes are compared again (else the original is put
    back, exit 3). A tool that is already the wrapper with a core equal to the copy is skipped (re-run =
    no-op).
--rollback --pre-switch DIR --config C --prefix P --hermes-bin H [--authorization TEXT] = unswitch, in order:
    (1) verify DIR against the manifest (mismatch -> 3, nothing changed); (2) C allow_live_write=false
    (atomic); (3) `H cron remove <DIR/cron-id>` when that job is listed, then `H cron list` must show neither
    the id nor any `inventory lock sync` job (c4-e5); (4) both tools restored from DIR (tmp in the same dir +
    os.replace, mode from the manifest), then the cores and sibling configs removed; (5) under the lock flock:
    every artifact that differs from the copy is first saved to DIR/unswitch-<UTC>/<role> with its line-diff
    count reported (c4-e1: owner prose written after the switch), the runtime files of the state_dir
    (queue/, pending-purge.json, audit-cursor.json, generated.json) are moved to DIR/unswitch-<UTC>/state/
    (c4-e2), then the artifacts are restored byte-identically; (6) `inventory migration unswitch
    --authorization TEXT` (without TEXT: `migration status` must say false); offline -> exit 4 `switched not
    reset` after (1)-(5); (7) verify tools + artifacts == manifest, `server-lock check` = 3 for every host,
    cron clean, switched false. A second --rollback changes nothing.
--drop-pre-switch DIR [--config C]
    Removes DIR only when it verifies against its manifest (decommission / final switch). With --config C
    (P2-D7 B5) C's pre_switch_dir is set to null atomically (mode kept) when it names DIR; a DIR that is
    already gone is then accepted (only the stale config value is cleared); a C naming another copy stays.
--upgrade-lib --prefix P --config C --lib L --server-lock T --server-registry R [--dry-run]
    Post-switch library upgrade (P2-D7 B5; no --pre-switch: the copy is dropped after the final switch).
    Refused (3, nothing changed; --dry-run too) unless T and R are byte-identical to this checkout's wrappers
    and each has its core next to it, BOTH installed sibling configs name exactly C (msm_config) and L
    (lib_dir) and their venv python lies under P (review R2: P, C, L must be the installed values), and
    L/msm_inventory exists. When L/msm_inventory already equals this checkout's package: no-op. Else, in
    order: venv, launcher and sibling configs are (re)written like install (a venv / PyYAML failure stops
    here, nothing swapped); the `server-lock check` codes of every registry host are taken; the old
    L/msm_inventory is copied to L-backup-<UTC>/ (0700; never pruned - remove old backups by hand once the
    new lib is verified); the new package is staged next to it and swapped in under the lock-dir flock by
    ONE atomic exchange of the two directories (renameat2 RENAME_EXCHANGE; on a filesystem without it, two
    renames with a gap of microseconds, still under the flock) (R4); then the installed
    `P/bin/inventory --help` must succeed (it imports the new lib; PYTHONPATH is not passed) and the
    wrapper's check codes must be unchanged (R3). Any failure after the swap - including an exception -
    swaps the old package back from the backup
    (exit 3, or 1 for an OS error). A concurrent owner unlock between the two checks gives a spurious, safe
    rollback: run the upgrade again.
--dry-run belongs to install and --upgrade-lib only; with --pre-switch-copy, --drop-pre-switch or --rollback
it is exit 2 before anything happens (B15:i1). --pre-switch-copy reads every source once under the lock flock
and checks the bytes it copies (B15:i2). --rollback step (1) also refuses (3) a copy whose registry holds an
UNLOCKED host (B15:i2) and a config whose artifact paths differ from the manifest's (B15:i3). The cron job of
G14 step 6 has the fixed name and script name `msm-lock-sync`; step (3) finds a leftover job by that name or
by the command text in any `hermes cron list` layout (B15:i4).
Manifest verification ignores exactly DIR/cron-id (written after the manifest, c4-e6) and the DIR/unswitch-*
archives of earlier rollbacks.
"""

import argparse
import ctypes
import datetime as dt
import difflib
import errno
import fcntl
import hashlib
import importlib.util
import json
import os
import shlex
import shutil
import stat
import subprocess
import sys
import sysconfig
import tempfile
import time

HERE = os.path.dirname(os.path.realpath(__file__))
REPO = os.path.dirname(HERE)
SRC = os.path.join(REPO, "src")
EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED, EXIT_OFFLINE = 0, 1, 2, 3, 4
ARTIFACTS = ("ssh_config", "ssh_sudo", "lock_registry", "llm_registry", "server_groups")
TOOLS = ("server_lock", "server_registry")
ROLES = ARTIFACTS + TOOLS
WRAPPER = {
    "server_lock": os.path.join(HERE, "server-lock"),
    "server_registry": os.path.join(HERE, "server-registry"),
}
CORE = {"server_lock": "server-lock-core", "server_registry": "server-registry-core.py"}
SIBLING = {"server_lock": "server-lock.msm.json", "server_registry": "server-registry.msm.json"}
MANIFEST, CRON_ID, ARCHIVE = "manifest.json", "cron-id", "unswitch-"
STATE_FILES = ("queue", "pending-purge.json", "audit-cursor.json", "generated.json")
SYNC_COMMAND = "inventory lock sync"
SYNC_JOB_NAME = "msm-lock-sync"  # B15:i4: the fixed name (and script name) G14 step 6 gives the cron job
MARKER = b"mr-server-management"
LOCK_TIMEOUT = 30.0


class Stop(Exception):  # noqa: N818 - a planned stop with its exit code
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def say(message):
    print(f"install: {message}", file=sys.stderr)


# ------------------------------------------------------------------------------------------------ files


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for block in iter(lambda: fh.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def put(path, data, mode, owner=None):
    """Atomic write: a tmp file in the same dir, fsync, os.replace - PATH exists at every instant."""
    directory = os.path.dirname(path)
    fd, tmp = tempfile.mkstemp(prefix=f".{os.path.basename(path)}.", suffix=".tmp", dir=directory)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            if owner is not None and os.geteuid() == 0:
                os.fchown(fh.fileno(), *owner)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    _fsync_dir(directory)


def read(path):
    with open(path, "rb") as fh:
        return fh.read()


def is_wrapper(data):
    return MARKER in data[:4096]


def load_config(path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise Stop(EXIT_USAGE, f"--config cannot be read ({type(exc).__name__})") from None
    paths = doc.get("paths") if isinstance(doc, dict) else None
    keys = ("ssh_config", "ssh_sudo", "lock_dir", "llm_registry", "server_groups")
    if not isinstance(paths, dict) or any(not isinstance(paths.get(k), str) for k in keys):
        raise Stop(EXIT_USAGE, "--config needs paths.{" + ",".join(keys) + "}")
    if any(not os.path.isabs(paths[k]) for k in keys):
        raise Stop(EXIT_USAGE, "--config paths must be absolute")
    return doc


def artifact_paths(cfg):
    p = cfg["paths"]
    return {
        "ssh_config": p["ssh_config"],
        "ssh_sudo": p["ssh_sudo"],
        "lock_registry": os.path.join(p["lock_dir"], "registry.yaml"),
        "llm_registry": p["llm_registry"],
        "server_groups": p["server_groups"],
    }


def registry_hosts(path):
    """[(name, state)] of a server-lock registry (the inventory's own parser)."""
    return registry_hosts_of(read(path))


def registry_hosts_of(data):
    """[(name, state)] of the registry BYTES (B15:i2: the check runs on the bytes that are copied)."""
    if SRC not in sys.path:
        sys.path.insert(0, SRC)
    from msm_inventory.parsers import ParseError, lock_registry  # noqa: PLC0415 - the checkout's package

    try:
        reg = lock_registry.parse(data.decode("utf-8"))
    except (ParseError, UnicodeDecodeError) as exc:
        raise Stop(EXIT_REFUSED, f"the lock registry does not parse ({type(exc).__name__})") from None
    return [(h["name"], h.get("state") or "LOCKED") for h in reg.hosts]


# ------------------------------------------------------------------------------------------------ manifest


def verify(directory):
    """The manifest entries by role when DIR matches its manifest, else Stop(3)."""
    try:
        with open(os.path.join(directory, MANIFEST), encoding="utf-8") as fh:
            doc = json.load(fh)
        files = {f["role"]: f for f in doc["files"]}
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise Stop(EXIT_REFUSED, f"the pre-switch manifest cannot be read ({type(exc).__name__})") from None
    if set(files) != set(ROLES):
        raise Stop(EXIT_REFUSED, "the pre-switch manifest does not list the 7 files")
    for role, f in files.items():
        copy = os.path.join(directory, role)
        if not os.path.isfile(copy) or os.path.islink(copy):
            raise Stop(EXIT_REFUSED, f"pre-switch copy does not match its manifest ({role} missing)")
        if os.path.getsize(copy) != f.get("size") or sha256(copy) != f.get("sha256"):
            raise Stop(EXIT_REFUSED, f"pre-switch copy does not match its manifest ({role} changed)")
    for name in os.listdir(directory):
        allowed = name in (MANIFEST, CRON_ID, *ROLES)
        archive = name.startswith(ARCHIVE) and os.path.isdir(os.path.join(directory, name))
        if not (allowed or archive):
            raise Stop(EXIT_REFUSED, "pre-switch copy does not match its manifest (an unknown file)")
    return files


def pre_switch_copy(args):
    if not (args.config and args.server_lock and args.server_registry):
        raise Stop(EXIT_USAGE, "--pre-switch-copy needs --config, --server-lock and --server-registry")
    directory = os.path.abspath(args.pre_switch_copy)
    if os.path.lexists(directory):
        raise Stop(EXIT_REFUSED, "the pre-switch dir exists already")
    sources = dict(artifact_paths(load_config(args.config)))
    sources.update(
        server_lock=os.path.abspath(args.server_lock), server_registry=os.path.abspath(args.server_registry)
    )
    for role, path in sources.items():
        if not os.path.isfile(path):
            raise Stop(EXIT_REFUSED, f"source missing: {role}")
    # B15:i2: every source is read ONCE, under the lock flock (no unlock can land in between), and the checks
    # below run on exactly the bytes that are written into the copy
    with flock(os.path.dirname(sources["lock_registry"])):
        taken = {role: (read(path), os.stat(path)) for role, path in sources.items()}
    for role in TOOLS:
        if is_wrapper(taken[role][0]):
            raise Stop(EXIT_REFUSED, f"{role} is already a wrapper: the original is gone (copy refused)")
    unlocked = unlocked_count(taken["lock_registry"][0])
    if unlocked:
        raise Stop(EXIT_REFUSED, f"{unlocked} host(s) UNLOCKED: relock first (the copy must be all-LOCKED)")
    os.makedirs(os.path.dirname(directory), exist_ok=True)
    os.mkdir(directory, 0o700)
    os.chmod(directory, 0o700)
    files = []
    try:
        for role in ROLES:
            src = sources[role]
            data, st = taken[role]
            fd = os.open(os.path.join(directory, role), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "wb") as fh:
                fh.write(data)
                fh.flush()
                os.fsync(fh.fileno())
            files.append(
                {
                    "role": role,
                    "path": src,
                    "sha256": hashlib.sha256(data).hexdigest(),
                    "size": len(data),
                    "mode": stat.S_IMODE(st.st_mode),
                    "uid": st.st_uid,
                    "gid": st.st_gid,
                }
            )
        text = json.dumps({"format": "msm-pre-switch/1", "files": files}, indent=1, sort_keys=True) + "\n"
        fd = os.open(os.path.join(directory, MANIFEST), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        _fsync_dir(directory)
        verify(directory)
    except BaseException:
        shutil.rmtree(directory, ignore_errors=True)
        raise
    print(f"pre-switch copy: {len(files)} files + manifest")
    return EXIT_OK


def unlocked_count(registry):
    return sum(1 for _n, state in registry_hosts_of(registry) if state != "LOCKED")


def drop_pre_switch(args):
    directory = os.path.abspath(args.drop_pre_switch)
    config = os.path.abspath(args.config) if args.config else None
    if os.path.lexists(directory) or config is None:
        verify(directory)
        shutil.rmtree(directory)
        print("pre-switch copy removed (unswitch is no longer possible)")
    elif not _names_copy(config, directory):
        raise Stop(EXIT_REFUSED, "the pre-switch dir does not exist and the config does not name it")
    else:
        print("pre-switch copy already removed")
    if config is not None:
        clear_pre_switch_dir(config, directory)
    return EXIT_OK


def _read_json(path):
    try:
        with open(path, encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError) as exc:
        raise Stop(EXIT_USAGE, f"--config cannot be read ({type(exc).__name__})") from None
    if not isinstance(doc, dict):
        raise Stop(EXIT_USAGE, "--config is not a JSON object")
    return doc


def _names_copy(config, directory):
    value = _read_json(config).get("pre_switch_dir")
    return isinstance(value, str) and os.path.abspath(value) == directory


def clear_pre_switch_dir(config, directory):
    """P2-D7 B5: pre_switch_dir -> null (atomic, mode kept) when the config names DIRECTORY."""
    doc = _read_json(config)
    if doc.get("pre_switch_dir") is None:
        return
    if not _names_copy(config, directory):
        print("config: pre_switch_dir names another copy (unchanged)")
        return
    doc["pre_switch_dir"] = None
    put(config, (json.dumps(doc, indent=1) + "\n").encode(), stat.S_IMODE(os.stat(config).st_mode))
    print("config: pre_switch_dir = null")


# ------------------------------------------------------------------------------------------------ install


def check_codes(tool, hosts):
    return {h: subprocess.run([tool, "check", h], capture_output=True, check=False).returncode for h in hosts}  # noqa: S603


def tool_state(role, entry):
    path = entry["path"]
    core = os.path.join(os.path.dirname(path), CORE[role])
    if os.path.isfile(path) and sha256(path) == entry["sha256"]:
        return "original"
    wrapped = os.path.isfile(path) and read(path) == read(WRAPPER[role])
    if wrapped and os.path.isfile(core) and sha256(core) == entry["sha256"]:
        return "installed"
    raise Stop(EXIT_REFUSED, f"{role} differs from the pre-switch copy and is not the installed wrapper")


def _same_tree(a, b):
    if not os.path.isdir(b):
        return False
    cmp = [
        os.path.relpath(os.path.join(r, n), a)
        for r, _d, ns in os.walk(a)
        for n in ns
        if "__pycache__" not in r
    ]
    return all(
        os.path.isfile(os.path.join(b, c)) and read(os.path.join(a, c)) == read(os.path.join(b, c))
        for c in cmp
    )


def _identical_tree(a, b):
    """The same files (no __pycache__) with the same bytes in both trees."""
    return os.path.isdir(a) and _same_tree(a, b) and _same_tree(b, a)


AT_FDCWD, RENAME_EXCHANGE = -100, 2
NO_EXCHANGE = (errno.EINVAL, errno.ENOSYS, errno.EOPNOTSUPP)


def exchange(a, b):
    """Swap the directory entries A and B in one step (Linux renameat2 RENAME_EXCHANGE); OSError when the
    kernel, libc or filesystem cannot (errno in NO_EXCHANGE)."""
    fn = getattr(ctypes.CDLL(None, use_errno=True), "renameat2", None)
    if fn is None:
        raise OSError(errno.ENOSYS, "renameat2 is not available", a)
    fn.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint]
    fn.restype = ctypes.c_int
    if fn(AT_FDCWD, os.fsencode(a), AT_FDCWD, os.fsencode(b), RENAME_EXCHANGE) != 0:
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), a)


def stage_lib(lib, src):
    """A copy of SRC (no __pycache__) at L/.msm_inventory.new, ready to be swapped in."""
    new = os.path.join(lib, ".msm_inventory.new")
    shutil.rmtree(new, ignore_errors=True)
    shutil.copytree(src, new, ignore=shutil.ignore_patterns("__pycache__"))
    return new


def swap_in(lib, new):
    """L/msm_inventory := the staged NEW. With an existing package: one atomic exchange (R4), else - only on
    a filesystem without RENAME_EXCHANGE - two renames with a gap. The previous package is removed afterwards.
    """
    dst = os.path.join(lib, "msm_inventory")
    old = new
    if os.path.isdir(dst):
        try:
            exchange(new, dst)
        except OSError as exc:
            if exc.errno not in NO_EXCHANGE:
                raise
            old = os.path.join(lib, ".msm_inventory.old")
            shutil.rmtree(old, ignore_errors=True)
            os.replace(dst, old)
            os.replace(new, dst)
    else:
        os.replace(new, dst)
    shutil.rmtree(old, ignore_errors=True)


def install_lib(lib):
    src, dst = os.path.join(SRC, "msm_inventory"), os.path.join(lib, "msm_inventory")
    if _same_tree(src, dst):
        return False
    os.makedirs(lib, exist_ok=True)
    swap_in(lib, stage_lib(lib, src))
    return True


def install_venv(prefix, lib):
    venv = os.path.join(prefix, "venv")
    python = os.path.join(venv, "bin", "python")
    if not os.path.exists(python):
        cmd = [sys.executable, "-m", "venv", "--without-pip", "--system-site-packages", venv]
        if subprocess.run(cmd, capture_output=True, check=False).returncode != 0:  # noqa: S603
            raise Stop(EXIT_ERROR, "the venv could not be created")
    probe = "import sysconfig; print(sysconfig.get_paths()['purelib'])"
    res = subprocess.run([python, "-c", probe], capture_output=True, text=True, check=False)  # noqa: S603
    site = res.stdout.strip()
    if res.returncode != 0 or not os.path.isabs(site):
        raise Stop(EXIT_ERROR, "the venv's site-packages cannot be found")
    pth = os.path.join(site, "msm-lib.pth")
    if not os.path.isfile(pth) or read(pth) != (lib + "\n").encode():
        put(pth, (lib + "\n").encode(), 0o644)
    ensure_yaml(python, site)
    return python


YAML_PROBE = "import yaml"


def ensure_yaml(python, site):
    """B14-D1: the wrappers' API paths need PyYAML; the venv must import it before any tool is replaced.
    When the interpreter running this installer is itself a venv that has it, its site-packages are linked
    (msm-base.pth, as --system-site-packages does for a base interpreter); otherwise the owner installs the
    hash-pinned lock."""

    def has_yaml():
        res = subprocess.run([python, "-c", YAML_PROBE], capture_output=True, check=False)  # noqa: S603
        return res.returncode == 0

    if has_yaml():
        return
    own = sysconfig.get_paths()["purelib"]
    base = os.path.join(site, "msm-base.pth")
    if sys.prefix != sys.base_prefix and importlib.util.find_spec("yaml") is not None:
        put(base, (own + "\n").encode(), 0o644)
        if has_yaml():
            return
    lock = os.path.join(REPO, "requirements", "cli-yaml.lock")
    raise Stop(
        EXIT_ERROR,
        f"PyYAML is missing in the venv (nothing replaced): run `{python} -m ensurepip` and "
        f"`{python} -m pip install --require-hashes --no-deps -r {lock}`, then install again",
    )


def write_if_changed(path, data, mode):
    if os.path.isfile(path) and read(path) == data and stat.S_IMODE(os.stat(path).st_mode) == mode:
        return False
    os.makedirs(os.path.dirname(path), exist_ok=True)
    put(path, data, mode)
    return True


def launcher_text(config, python):
    run = "import sys; from msm_inventory.cli import main; sys.exit(main())"
    return (
        "#!/bin/sh\n# inventory launcher (mr-server-management; written by hermes/install.py)\n"
        f"MSM_CONFIG={shlex.quote(config)}\nexport MSM_CONFIG\n"
        f'exec {shlex.quote(python)} -c {shlex.quote(run)} "$@"\n'
    )


def install_tool(role, entry, hosts):
    path = entry["path"]
    core = os.path.join(os.path.dirname(path), CORE[role])
    mode, owner = entry["mode"], (entry["uid"], entry["gid"])
    before = check_codes(path, hosts) if role == "server_lock" else None
    fd, tmp = tempfile.mkstemp(prefix=f".{CORE[role]}.", dir=os.path.dirname(path))
    os.close(fd)  # an fd open for writing would make the exec of the core fail (ETXTBSY)
    shutil.copy2(path, tmp)  # cp -p
    os.replace(tmp, core)
    if read(core) != read(path) or (role == "server_lock" and check_codes(core, hosts) != before):
        os.unlink(core)
        raise Stop(EXIT_REFUSED, f"{role}: the core does not answer like the original; nothing replaced")
    put(path, read(WRAPPER[role]), mode, owner)
    if role == "server_lock" and check_codes(path, hosts) != before:
        put(path, read(core), mode, owner)
        raise Stop(
            EXIT_REFUSED, "server_lock: the wrapper answers differently; the original is back in place"
        )


def write_runtime(prefix, config, lib, tool_paths):
    """venv, launcher and the sibling configs next to TOOL_PATHS (role -> tool path); returns the python."""
    python = install_venv(prefix, lib)
    write_if_changed(os.path.join(prefix, "bin", "inventory"), launcher_text(config, python).encode(), 0o755)
    sibling = {"msm_config": config, "lib_dir": lib, "python": python}  # B14-D1: the venv with PyYAML
    sibling = json.dumps(sibling, indent=1, sort_keys=True).encode() + b"\n"
    for role, path in tool_paths.items():
        write_if_changed(os.path.join(os.path.dirname(path), SIBLING[role]), sibling, 0o600)
    return python


def check_installed(tools, prefix, config, lib):
    """R2: --prefix / --config / --lib must be the values of the installed sibling configs (both), else
    Stop(3) before anything is written."""
    for role, tool in tools.items():
        name = SIBLING[role]
        try:
            with open(os.path.join(os.path.dirname(tool), name), encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as exc:
            raise Stop(
                EXIT_REFUSED, f"the installed {name} cannot be read ({type(exc).__name__}); nothing changed"
            ) from None
        if not isinstance(doc, dict):
            raise Stop(EXIT_REFUSED, f"the installed {name} is not a JSON object; nothing changed")
        python = doc.get("python")
        launcher = os.path.join(prefix, "bin", "inventory")
        mismatch = [
            opt
            for opt, ok in (
                ("config", doc.get("msm_config") == config),
                ("lib", doc.get("lib_dir") == lib),
                (
                    "prefix",
                    os.path.abspath(python).startswith(prefix + os.sep)
                    if isinstance(python, str)
                    else python is None and os.path.isfile(launcher),
                ),
            )
            if not ok
        ]
        if mismatch:
            raise Stop(
                EXIT_REFUSED,
                f"--{', --'.join(mismatch)} differ(s) from the installed {name}: pass the installed values "
                "(nothing changed)",
            )


def smoke_test(prefix):
    """R3: the installed launcher imports the lib; PYTHONPATH & co. are dropped so nothing masks it."""
    launcher = os.path.join(prefix, "bin", "inventory")
    env = {k: v for k, v in os.environ.items() if k not in ("PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP")}
    try:
        res = subprocess.run(  # noqa: S603 - the launcher install.py wrote
            [launcher, "--help"], capture_output=True, env=env, cwd=prefix, timeout=120, check=False
        )
    except (OSError, subprocess.SubprocessError) as exc:
        raise Stop(EXIT_REFUSED, f"`inventory --help` cannot be run ({type(exc).__name__})") from None
    if res.returncode != 0:
        raise Stop(EXIT_REFUSED, f"`inventory --help` fails with the new lib (exit {res.returncode})")


def upgrade_lib(args):  # noqa: C901, PLR0912 - one step per line of the module doc
    """P2-D7 B5: the post-switch library upgrade (see the module doc)."""
    names = ("prefix", "config", "lib", "server_lock", "server_registry")
    missing = [n for n in names if not getattr(args, n)]
    if missing:
        raise Stop(EXIT_USAGE, "--upgrade-lib needs --" + ", --".join(m.replace("_", "-") for m in missing))
    if args.pre_switch:
        raise Stop(EXIT_USAGE, "--upgrade-lib is the post-switch mode: no --pre-switch")
    prefix, lib, config = (os.path.abspath(p) for p in (args.prefix, args.lib, args.config))
    cfg = load_config(config)
    tools = {
        "server_lock": os.path.abspath(args.server_lock),
        "server_registry": os.path.abspath(args.server_registry),
    }
    for role, path in tools.items():
        core = os.path.join(os.path.dirname(path), CORE[role])
        wrapped = os.path.isfile(path) and read(path) == read(WRAPPER[role])
        if not (wrapped and os.path.isfile(core) and not is_wrapper(read(core))):
            raise Stop(
                EXIT_REFUSED,
                f"{role} is not the installed wrapper with its core next to it (nothing changed)",
            )
    check_installed(tools, prefix, config, lib)
    src, dst = os.path.join(SRC, "msm_inventory"), os.path.join(lib, "msm_inventory")
    if not os.path.isfile(os.path.join(dst, "__init__.py")):
        raise Stop(EXIT_REFUSED, f"the installed lib {dst} is missing: nothing to upgrade (nothing changed)")
    current = _identical_tree(src, dst)
    if args.dry_run:
        todo = "already current" if current else f"backup to {lib}-backup-<UTC>/, then swap"
        print(f"dry-run: lib {dst}: {todo}; venv + launcher -> {prefix}")
        return EXIT_OK
    write_runtime(prefix, config, lib, tools)  # R3: venv / PyYAML before anything is swapped
    if current:
        print("lib: already current (nothing to upgrade)")
        return EXIT_OK
    lock_dir = cfg["paths"]["lock_dir"]
    hosts = [n for n, _s in registry_hosts(artifact_paths(cfg)["lock_registry"])]
    before = check_codes(tools["server_lock"], hosts)
    stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S.%fZ")
    backup = f"{lib}-backup-{stamp}"
    os.mkdir(backup, 0o700)
    os.chmod(backup, 0o700)
    old = os.path.join(backup, "msm_inventory")
    shutil.copytree(dst, old, ignore=shutil.ignore_patterns("__pycache__"))
    new = stage_lib(lib, src)
    with flock(lock_dir):  # R4: no lockops / lock sync caller is inside its critical section during the swap
        swap_in(lib, new)
    try:
        smoke_test(prefix)
        if check_codes(tools["server_lock"], hosts) != before:
            raise Stop(EXIT_REFUSED, "the wrapper answers differently after the upgrade")
    except BaseException as exc:
        staged = stage_lib(lib, old)
        with flock(lock_dir):
            swap_in(lib, staged)
        restored = f"the old lib is restored from {backup}"
        if isinstance(exc, Stop):
            raise Stop(EXIT_REFUSED, f"{exc}: {restored}") from None
        say(f"the upgrade failed after the swap ({type(exc).__name__}): {restored}")
        raise
    print(f"lib upgraded: {dst} (old lib kept in {backup}; backups are never pruned)")
    return EXIT_OK


def install(args):
    missing = [n for n in ("prefix", "config", "lib", "pre_switch") if not getattr(args, n)]
    if missing:
        raise Stop(EXIT_USAGE, "install needs --" + ", --".join(m.replace("_", "-") for m in missing))
    prefix, lib, config = (os.path.abspath(p) for p in (args.prefix, args.lib, args.config))
    manifest = verify(args.pre_switch)
    cfg = load_config(config)
    states = {role: tool_state(role, manifest[role]) for role in TOOLS}
    if args.dry_run:
        print(f"dry-run: lib -> {lib}/msm_inventory; venv + launcher -> {prefix}")
        for role in TOOLS:
            todo = (
                "already installed" if states[role] == "installed" else "core copy + atomic wrapper replace"
            )
            print(f"dry-run: {role}: {todo}")
        return EXIT_OK
    install_lib(lib)
    write_runtime(prefix, config, lib, {role: manifest[role]["path"] for role in TOOLS})
    hosts = [n for n, _s in registry_hosts(artifact_paths(cfg)["lock_registry"])]
    for role in TOOLS:
        if states[role] == "original":
            install_tool(role, manifest[role], hosts)
            print(f"{role}: wrapper installed (core kept next to it)")
        else:
            print(f"{role}: already installed")
    return EXIT_OK


# ------------------------------------------------------------------------------------------------ rollback


class flock:  # noqa: N801 - used like the lockops context manager
    def __init__(self, lock_dir):
        self.path = os.path.join(lock_dir, ".lock")

    def __enter__(self):
        self.fd = os.open(self.path, os.O_RDWR | os.O_CREAT, 0o600)
        deadline = time.monotonic() + LOCK_TIMEOUT
        while True:
            try:
                fcntl.flock(self.fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return self
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    os.close(self.fd)
                    raise Stop(EXIT_ERROR, "the registry lock is held by another process") from None
                time.sleep(0.05)

    def __exit__(self, *exc):
        os.close(self.fd)


def set_live_write_false(config):
    with open(config, encoding="utf-8") as fh:
        doc = json.load(fh)
    if doc.get("allow_live_write") is False:
        return
    doc["allow_live_write"] = False
    put(config, (json.dumps(doc, indent=1) + "\n").encode(), stat.S_IMODE(os.stat(config).st_mode))
    print("config: allow_live_write = false")


def hermes(binary, *args):
    try:
        res = subprocess.run([binary, *args], capture_output=True, text=True, check=False, timeout=60)  # noqa: S603
    except (OSError, subprocess.SubprocessError) as exc:
        return 127, f"({type(exc).__name__})"
    return res.returncode, res.stdout


def remove_cron(directory, binary):
    """Step 3: the problems left (empty = cron clean)."""
    cron_id = None
    with_id = os.path.join(directory, CRON_ID)
    if os.path.isfile(with_id):
        cron_id = read(with_id).decode("utf-8", "replace").strip() or None
    problems = []
    if cron_id:
        code, listing = hermes(binary, "cron", "list")
        if code == 0 and cron_id in listing.split():
            code, _out = hermes(binary, "cron", "remove", cron_id)
            if code != 0:
                problems.append(f"`hermes cron remove` failed (exit {code})")
            else:
                print("cron: the sync job was removed")
    code, listing = hermes(binary, "cron", "list")
    if code != 0:
        problems.append(f"`hermes cron list` failed (exit {code})")
    elif (cron_id and cron_id in listing.split()) or any(
        SYNC_COMMAND in line or SYNC_JOB_NAME in line for line in listing.splitlines()
    ):
        # format-agnostic (B15:i4): the real `hermes cron list` prints a block per job whose Name: / Script:
        # lines carry the job's fixed name, an older one-line layout the command text - either line matches
        problems.append(
            f"a lock sync cron job (`{SYNC_JOB_NAME}` / `{SYNC_COMMAND}`) is still listed: remove it by hand"
        )
    return problems


def restore_tools(manifest, directory):
    for role in TOOLS:
        entry = manifest[role]
        path, data = entry["path"], read(os.path.join(directory, role))
        same = os.path.isfile(path) and read(path) == data
        if not (same and stat.S_IMODE(os.stat(path).st_mode) == entry["mode"]):
            put(path, data, entry["mode"], (entry["uid"], entry["gid"]))
            print(f"{role}: original restored")
        tool_dir = os.path.dirname(path)
        for name in (CORE[role], SIBLING[role]):
            extra = os.path.join(tool_dir, name)
            if os.path.lexists(extra):
                os.unlink(extra)


def _changed_lines(old, new):
    a = old.decode("utf-8", "replace").splitlines()
    b = new.decode("utf-8", "replace").splitlines()
    return sum(1 for d in difflib.ndiff(a, b) if d[:1] in "+-")


def restore_artifacts(manifest, directory, cfg):
    targets = artifact_paths(cfg)
    state_dir = cfg.get("state_dir")
    with flock(cfg["paths"]["lock_dir"]):
        differing = []
        for role in ARTIFACTS:
            path = targets[role]
            if (
                not os.path.isfile(path)
                or sha256(path) != manifest[role]["sha256"]
                or stat.S_IMODE(os.stat(path).st_mode) != manifest[role]["mode"]
            ):
                differing.append(role)
        runtime = [n for n in STATE_FILES if state_dir and os.path.lexists(os.path.join(state_dir, n))]
        if not differing and not runtime:
            return
        stamp = dt.datetime.now(dt.UTC).strftime("%Y%m%dT%H%M%S.%fZ")
        archive = os.path.join(directory, ARCHIVE + stamp)
        os.mkdir(archive, 0o700)
        for role in differing:
            path = targets[role]
            if os.path.isfile(path):
                current = read(path)
                put(os.path.join(archive, role), current, 0o600)
                copy = read(os.path.join(directory, role))
                n = _changed_lines(copy, current)
                print(f"{role}: {n} line(s) differ from the pre-switch copy; current file saved in {archive}")
        if runtime:
            os.mkdir(os.path.join(archive, "state"), 0o700)
            for name in runtime:
                shutil.move(os.path.join(state_dir, name), os.path.join(archive, "state", name))
            print(f"state_dir: {len(runtime)} runtime file(s) moved to {archive}/state")
        for role in differing:
            entry = manifest[role]
            put(
                targets[role],
                read(os.path.join(directory, role)),
                entry["mode"],
                (entry["uid"], entry["gid"]),
            )
            print(f"{role}: restored from the pre-switch copy")


def inventory_cmd(prefix):
    launcher = os.path.join(prefix, "bin", "inventory")
    if os.path.isfile(launcher) and os.access(launcher, os.X_OK):
        return [launcher]
    return [sys.executable, os.path.join(REPO, "cli", "inventory")]


def reset_switched(args, config):
    """Step 6: None when switched is false afterwards, else the exit code + message."""
    env = {**os.environ, "MSM_CONFIG": config}
    base = inventory_cmd(os.path.abspath(args.prefix))
    if args.authorization is not None:
        cmd = [*base, "migration", "unswitch", "--authorization", args.authorization]
    else:
        cmd = [*base, "migration", "status"]
    res = subprocess.run(cmd, capture_output=True, text=True, env=env, check=False)  # noqa: S603
    if res.returncode == EXIT_OFFLINE:
        return EXIT_OFFLINE, "switched not reset (API offline): rerun --rollback when the API answers"
    if res.returncode != 0:
        return EXIT_ERROR, f"switched not reset (inventory migration exit {res.returncode})"
    if args.authorization is None and "switched: false" not in res.stdout:
        return EXIT_OFFLINE, "switched not reset: migration.switched is true, pass --authorization TEXT"
    print(res.stdout.strip())
    return None


def final_check(manifest, cfg, problems):
    targets = artifact_paths(cfg)
    for role in ROLES:
        path = manifest[role]["path"] if role in TOOLS else targets[role]
        if not os.path.isfile(path) or sha256(path) != manifest[role]["sha256"]:
            problems.append(f"verify: {role} differs from the pre-switch copy")
    tool = manifest["server_lock"]["path"]
    if os.access(tool, os.X_OK):
        hosts = [n for n, _s in registry_hosts(targets["lock_registry"])]
        open_hosts = sum(1 for code in check_codes(tool, hosts).values() if code != EXIT_REFUSED)
        if open_hosts:
            problems.append(f"verify: `server-lock check` is not 3 for {open_hosts} host(s)")
    return problems


def check_copy(manifest, directory, cfg):
    """Step 1 (before any change): the copy is all-LOCKED (B15:i2) and the config names exactly the files the
    copy was taken from (B15:i3) - else Stop(3)."""
    targets = artifact_paths(cfg)
    if any(os.path.abspath(targets[r]) != os.path.abspath(manifest[r]["path"]) for r in ARTIFACTS):
        raise Stop(EXIT_REFUSED, "the config does not name the files of the pre-switch copy (unchanged)")
    unlocked = unlocked_count(read(os.path.join(directory, "lock_registry")))
    if unlocked:
        raise Stop(EXIT_REFUSED, f"the pre-switch copy holds {unlocked} UNLOCKED host(s) (nothing changed)")


def rollback(args):
    missing = [n for n in ("pre_switch", "config", "prefix", "hermes_bin") if not getattr(args, n)]
    if missing:
        raise Stop(EXIT_USAGE, "--rollback needs --" + ", --".join(m.replace("_", "-") for m in missing))
    if args.authorization is not None and not any(ch.isalnum() for ch in args.authorization):
        raise Stop(EXIT_USAGE, "--authorization must not be blank")
    directory, config = os.path.abspath(args.pre_switch), os.path.abspath(args.config)
    manifest = verify(directory)  # (1)
    cfg = load_config(config)
    check_copy(manifest, directory, cfg)  # (1) still: nothing has changed yet
    set_live_write_false(config)  # (2)
    problems = remove_cron(directory, os.path.abspath(args.hermes_bin))  # (3)
    restore_tools(manifest, directory)  # (4)
    restore_artifacts(manifest, directory, cfg)  # (5)
    switched = reset_switched(args, config)  # (6)
    problems = final_check(manifest, cfg, problems)  # (7)
    for p in problems:
        say(p)
    if switched is not None:
        say(switched[1])
        return switched[0]
    if problems:
        return EXIT_ERROR
    print("unswitch complete: originals and artifacts restored, migration.switched = false")
    return EXIT_OK


# ------------------------------------------------------------------------------------------------ main


def parser():
    p = argparse.ArgumentParser(prog="install.py", description=__doc__.split("\n")[0])
    p.add_argument("--pre-switch-copy", metavar="DIR")
    p.add_argument("--drop-pre-switch", metavar="DIR")
    p.add_argument("--rollback", action="store_true")
    p.add_argument("--upgrade-lib", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--prefix")
    p.add_argument("--config")
    p.add_argument("--lib")
    p.add_argument("--pre-switch", metavar="DIR")
    p.add_argument("--server-lock", metavar="PATH")
    p.add_argument("--server-registry", metavar="PATH")
    p.add_argument("--hermes-bin", metavar="PATH")
    p.add_argument("--authorization", metavar="TEXT")
    return p


def main(argv=None):
    p = parser()
    try:
        args = p.parse_args(argv)
    except SystemExit as exc:
        return EXIT_USAGE if exc.code else EXIT_OK
    modes = [m for m in (args.pre_switch_copy, args.drop_pre_switch, args.rollback, args.upgrade_lib) if m]
    try:
        if len(modes) > 1:
            raise Stop(
                EXIT_USAGE,
                "choose one of --pre-switch-copy, --drop-pre-switch, --rollback, --upgrade-lib, install",
            )
        if (
            modes and args.dry_run and not args.upgrade_lib
        ):  # B15:i1: a preview must never perform a real change
            raise Stop(
                EXIT_USAGE,
                "--dry-run is for install and --upgrade-lib only (never with a copy, drop or rollback)",
            )
        if args.upgrade_lib:
            return upgrade_lib(args)
        if args.pre_switch_copy:
            return pre_switch_copy(args)
        if args.drop_pre_switch:
            return drop_pre_switch(args)
        if args.rollback:
            return rollback(args)
        if not any((args.prefix, args.config, args.lib, args.pre_switch)):
            p.print_usage(sys.stderr)
            return EXIT_USAGE
        return install(args)
    except Stop as exc:
        say(str(exc))
        return exc.code
    except OSError as exc:
        where = os.path.basename(exc.filename) if isinstance(exc.filename, str) else "?"
        say(f"failed ({type(exc).__name__}: {exc.strerror or 'error'}; {where})")
        return EXIT_ERROR


if __name__ == "__main__":
    sys.exit(main())
