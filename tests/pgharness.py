"""Test PostgreSQL harness (T02): a session server from MSM_TEST_DSN or a throwaway cluster from PG_BIN.

PG binaries get the extracted libraries through `child_env()` per spawned command only; this module never
touches os.environ (c3-e1). This file and tests/subproc.py are the only test modules allowed to spawn
processes (plan 1.10).
"""

from __future__ import annotations

import os
import re
import shutil
import subprocess
import tempfile
import uuid
from collections.abc import Mapping
from pathlib import Path

import psycopg
from psycopg import conninfo, sql

REPO = Path(__file__).resolve().parent.parent
DEV_POSTGRES = REPO / "scripts" / "dev-postgres.sh"
# The ONLY variables a PG child inherits (no secrets, no test-guard env); LD_LIBRARY_PATH is set per child.
_CHILD_KEEP = ("PATH", "HOME", "USER", "LOGNAME", "LANG", "LC_ALL", "LC_CTYPE", "TZ", "TMPDIR")


class RedactedDSN(str):
    """A DSN that renders as a placeholder (B3:r8): pytest shows arguments and locals of failing frames, so
    the raw MSM_TEST_DSN (it may carry a password) travels through resolve_mode()/start_server() like this."""

    def __repr__(self) -> str:
        return "<dsn redacted>"

    __str__ = str.__str__


class NoPostgres(RuntimeError):
    """Neither MSM_TEST_DSN nor PG_BIN is set (and MSM_ALLOW_NO_PG is not 1)."""


def resolve_mode(env: Mapping[str, str]) -> tuple[str, str | None]:
    if env.get("MSM_TEST_DSN"):
        return "dsn", RedactedDSN(env["MSM_TEST_DSN"])
    if env.get("PG_BIN"):
        return "temp", env["PG_BIN"]
    if env.get("MSM_ALLOW_NO_PG") == "1":
        return "none", None
    raise NoPostgres(
        'no PostgreSQL for tests: run `eval "$(scripts/dev-postgres.sh env)"` (PG_BIN) or set MSM_TEST_DSN; '
        "MSM_ALLOW_NO_PG=1 skips the PG tests explicitly"
    )


def child_env(pg_bin: str, base: Mapping[str, str] | None = None) -> dict[str, str]:
    """Env for ONE PG child: allowlisted base vars plus the extracted library dirs of pg_bin."""
    env = _minimal_env(base)
    root = install_root(pg_bin)
    major = Path(pg_bin).parent.name
    env["LD_LIBRARY_PATH"] = f"{root}/usr/lib/x86_64-linux-gnu:{root}/usr/lib/postgresql/{major}/lib"
    env.setdefault("LC_ALL", "C")
    return env


def install_root(pg_bin: str | os.PathLike) -> Path:
    """The dev-postgres extraction root of PG_BIN (<root>/usr/lib/postgresql/<major>/bin)."""
    return Path(pg_bin).parents[4]


class _Env(dict):
    """Child env whose repr never shows values (pytest prints arguments of failing frames)."""

    def __repr__(self) -> str:
        return f"<child env: {len(self)} vars>"


def _minimal_env(base: Mapping[str, str] | None = None) -> _Env:
    src = os.environ if base is None else base
    return _Env({k: src[k] for k in _CHILD_KEEP if k in src})


def _run(argv: list[str], env: _Env) -> str:
    # env stays an _Env all the way into subprocess.run (any Mapping works), so a failing frame shows
    # `<child env: N vars>`, never values (B1:r6).
    res = subprocess.run(argv, env=env, capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"{Path(argv[0]).name} failed ({res.returncode}): {res.stderr.strip()[-2000:]}")
    return res.stdout


def dev_postgres(command: str, root: str | os.PathLike | None = None) -> str:
    """Run scripts/dev-postgres.sh COMMAND (env/status) and return its stdout.

    root (else MSM_PG_ROOT of this process, else the script default) reaches the script as MSM_PG_ROOT.
    """
    env = _minimal_env()
    root = root if root is not None else os.environ.get("MSM_PG_ROOT")
    if root:
        env["MSM_PG_ROOT"] = os.fspath(root)
    return _run(["bash", str(DEV_POSTGRES), command], env)


class TempCluster:
    """initdb + pg_ctl in a temp dir; unix socket only (no TCP), trust auth, fsync off."""

    def __init__(self, pg_bin: str):
        self.pg_bin = pg_bin
        self.env = child_env(pg_bin)
        self.base = Path(tempfile.mkdtemp(prefix="msmpg-"))
        self.data = self.base / "data"
        self.sock = self.base / "s"
        self.sock.mkdir()
        self.user = "msm_test"

    def _bin(self, name: str) -> str:
        return str(Path(self.pg_bin) / name)

    def start(self) -> str:
        _run(
            [
                self._bin("initdb"),
                "-D",
                str(self.data),
                "-U",
                self.user,
                "-A",
                "trust",
                "-E",
                "UTF8",
                "--locale=C",
                "--no-sync",
            ],
            self.env,
        )
        opts = (
            f"-c listen_addresses='' -k {self.sock} -p 5432 -c fsync=off -c jit=off -c full_page_writes=off"
        )
        _run(
            [
                self._bin("pg_ctl"),
                "-D",
                str(self.data),
                "-o",
                opts,
                "-l",
                str(self.base / "log"),
                "-w",
                "start",
            ],
            self.env,
        )
        return conninfo.make_conninfo(host=str(self.sock), port="5432", user=self.user, dbname="postgres")

    def stop(self) -> None:
        try:
            if (self.data / "postmaster.pid").exists():
                _run([self._bin("pg_ctl"), "-D", str(self.data), "-m", "fast", "-w", "stop"], self.env)
        finally:
            shutil.rmtree(self.base, ignore_errors=True)


def dsn_password(dsn: str) -> str | None:
    """The password of DSN: its own `password`, else the first matching entry of its `passfile` (libpq rules:
    host, port, database, user, each `*` or equal; `\\:` and `\\\\` escapes). None when there is neither."""
    params = conninfo.conninfo_to_dict(str.__str__(dsn))
    if params.get("password"):
        return str(params["password"])
    passfile = params.get("passfile")
    if not passfile:
        return None
    want = [str(params.get(k) or "") for k in ("host", "port", "dbname", "user")]
    want[1] = want[1] or "5432"
    for line in Path(passfile).read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#"):
            continue
        fields = [f.replace("\\:", ":").replace("\\\\", "\\") for f in re.split(r"(?<!\\):", line)]
        if len(fields) == 5 and all(f == "*" or f == w for f, w in zip(fields[:4], want, strict=True)):
            return fields[4]
    return None


def _passfile_field(value: str) -> str:
    return value.replace("\\", "\\\\").replace(":", "\\:")


class Server:
    """A reachable PG server; create_db() hands out empty databases.

    B1:a4: a password in the admin DSN (MSM_TEST_DSN in CI) moves into a 0600 passfile in a private temp
    dir; every DSN this harness hands out carries only `passfile=...`, so no password can reach pytest's
    failure output (funcargs, psycopg frames).
    """

    def __init__(self, admin_dsn: str, cluster: TempCluster | None = None):
        self.cluster = cluster
        self._passdir: str | None = None
        params = conninfo.conninfo_to_dict(admin_dsn)
        password = params.pop("password", None)
        if password is None:
            self.admin_dsn = str.__str__(admin_dsn)
            return
        password = RedactedDSN(password)
        self._passdir = tempfile.mkdtemp(prefix="msmpass-")
        passfile = Path(self._passdir) / "pgpass"
        fields = [str(params.get(k) or "*") for k in ("host", "port")] + ["*", str(params.get("user") or "*")]
        fd = os.open(passfile, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(":".join(_passfile_field(f) for f in [*fields, str(password)]) + "\n")
        params["passfile"] = str(passfile)
        self.admin_dsn = conninfo.make_conninfo(**params)

    def create_db(self) -> str:
        name = f"msm_test_{uuid.uuid4().hex[:12]}"
        with psycopg.connect(self.admin_dsn, autocommit=True) as conn:
            conn.execute(
                sql.SQL("CREATE DATABASE {} TEMPLATE template0 ENCODING 'UTF8'").format(sql.Identifier(name))
            )
        return conninfo.make_conninfo(self.admin_dsn, dbname=name)

    def drop_db(self, dsn: str) -> None:
        name = conninfo.conninfo_to_dict(dsn)["dbname"]
        with psycopg.connect(self.admin_dsn, autocommit=True) as conn:
            conn.execute(sql.SQL("DROP DATABASE IF EXISTS {} WITH (FORCE)").format(sql.Identifier(str(name))))

    def close(self) -> None:
        try:
            if self.cluster is not None:
                self.cluster.stop()
        finally:
            if self._passdir is not None:
                shutil.rmtree(self._passdir, ignore_errors=True)


def start_server(mode: str, value: str | None) -> Server:
    if mode == "dsn" and value:
        return Server(RedactedDSN(value))
    if mode == "temp" and value:
        cluster = TempCluster(value)
        try:
            return Server(cluster.start(), cluster)
        except BaseException:
            cluster.stop()
            raise
    raise NoPostgres(f"cannot start PostgreSQL in mode {mode!r}")
