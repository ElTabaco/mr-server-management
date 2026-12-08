"""Test PostgreSQL harness (T02): a session server from MSM_TEST_DSN or a throwaway cluster from PG_BIN.

PG binaries get the extracted libraries through `child_env()` per spawned command only; this module never
touches os.environ (c3-e1). This file and tests/subproc.py are the only test modules allowed to spawn
processes (plan 1.10).
"""

from __future__ import annotations

import os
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
_DROP_FROM_CHILD = (
    "LD_LIBRARY_PATH",
    "PYTHONPATH",
    "PYTHONHOME",
    "PYTHONSTARTUP",
    "MSM_FORBID_LIVE",
    "MSM_RUN_TOOL_CHILD",
    "MSM_EXTRA_LIVE_PATHS",
)


class NoPostgres(RuntimeError):
    """Neither MSM_TEST_DSN nor PG_BIN is set (and MSM_ALLOW_NO_PG is not 1)."""


def resolve_mode(env: Mapping[str, str]) -> tuple[str, str | None]:
    if env.get("MSM_TEST_DSN"):
        return "dsn", env["MSM_TEST_DSN"]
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
    root = Path(pg_bin).parents[4]  # <root>/usr/lib/postgresql/<major>/bin
    major = Path(pg_bin).parent.name
    env["LD_LIBRARY_PATH"] = f"{root}/usr/lib/x86_64-linux-gnu:{root}/usr/lib/postgresql/{major}/lib"
    env.setdefault("LC_ALL", "C")
    return env


class _Env(dict):
    """Child env whose repr never shows values (pytest prints arguments of failing frames)."""

    def __repr__(self) -> str:
        return f"<child env: {len(self)} vars>"


def _minimal_env(base: Mapping[str, str] | None = None) -> _Env:
    src = os.environ if base is None else base
    return _Env({k: src[k] for k in _CHILD_KEEP if k in src and k not in _DROP_FROM_CHILD})


def _run(argv: list[str], env: Mapping[str, str]) -> str:
    res = subprocess.run(argv, env=dict(env), capture_output=True, text=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"{Path(argv[0]).name} failed ({res.returncode}): {res.stderr.strip()[-2000:]}")
    return res.stdout


def dev_postgres(command: str) -> str:
    """Run scripts/dev-postgres.sh COMMAND (env/status) and return its stdout."""
    return _run(["bash", str(DEV_POSTGRES), command], _minimal_env())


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


class Server:
    """A reachable PG server; create_db() hands out empty databases."""

    def __init__(self, admin_dsn: str, cluster: TempCluster | None = None):
        self.admin_dsn = admin_dsn
        self.cluster = cluster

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
        if self.cluster is not None:
            self.cluster.stop()


def start_server(mode: str, value: str | None) -> Server:
    if mode == "dsn" and value:
        return Server(value)
    if mode == "temp" and value:
        cluster = TempCluster(value)
        try:
            return Server(cluster.start(), cluster)
        except BaseException:
            cluster.stop()
            raise
    raise NoPostgres(f"cannot start PostgreSQL in mode {mode!r}")
