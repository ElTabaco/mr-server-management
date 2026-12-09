"""CLI test harness (T30): a real API (uvicorn in a thread on 127.0.0.1, an ephemeral port) on a fresh
database seeded with expected_snapshot.json (running_api), plus run_cli() - the CLI is spawned ONLY through
tests/subproc.run_tool (kind "cli": MSM_CONFIG and every config path under tmp, guard env built into the
child env, never exported).

MSM_CLI_PYTHON (optional) picks the interpreter that runs cli/inventory, e.g. /usr/bin/python3 for the
stdlib-only check; default: the test interpreter.
"""

from __future__ import annotations

import contextlib
import json
import os
import socket
import sys
import threading
import time
from pathlib import Path

import dbseed
import factories as f
import uvicorn
from subproc import REPO, run_tool
from test_api_core import RO, RW, settings

from msm_api import db, main

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
CLI = REPO / "cli" / "inventory"
APP_ROLE = {"options": "-c role=msm_app"}


def cli_python() -> str:
    return os.environ.get("MSM_CLI_PYTHON") or sys.executable


class _Api:
    def __init__(self, dsn: str) -> None:
        database = db.Database(dsn, backoff_initial=0, kwargs=APP_ROLE)
        self.app = main.create_app(settings(), database=database)
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.bind(("127.0.0.1", 0))
        self.url = f"http://127.0.0.1:{self.sock.getsockname()[1]}"
        config = uvicorn.Config(self.app, log_level="warning", lifespan="off", access_log=False)
        self.server = uvicorn.Server(config)
        self.thread = threading.Thread(target=self.server.run, kwargs={"sockets": [self.sock]}, daemon=True)

    def __enter__(self) -> _Api:
        self.thread.start()
        deadline = time.monotonic() + 15
        while not self.server.started:
            if time.monotonic() > deadline or not self.thread.is_alive():
                raise RuntimeError("the test API did not start")
            time.sleep(0.02)
        return self

    def __exit__(self, *exc) -> None:
        self.server.should_exit = True
        self.thread.join(15)
        self.sock.close()
        self.app.state.db.close()


@contextlib.contextmanager
def running_api(fresh_db: str):
    """(api url, admin connection) of a running API on a seeded database (wrap it in a fixture)."""
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        with _Api(fresh_db) as server:
            yield server.url, admin


def dead_url() -> str:
    """An http URL on 127.0.0.1 where nothing listens (connection refused)."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    return f"http://127.0.0.1:{port}"


def write_config(tmp: Path, **values) -> Path:
    """config.json under TMP; state_dir defaults to TMP/state."""
    cfg = {"state_dir": str(tmp / "state"), **values}
    path = tmp / "config.json"
    path.write_text(json.dumps(cfg), encoding="utf-8")
    return path


def run_cli(tmp: Path, args: list[str], *, env: dict | None = None, config: dict | None = None, timeout=60):
    """Run cli/inventory ARGS under run_tool kind cli; config.json is (re)written from CONFIG."""
    path = write_config(tmp, **(config or {}))
    child_env = {"MSM_CONFIG": str(path), **(env or {})}
    return run_tool("cli", [cli_python(), str(CLI), *args], child_env, tmp, cwd=tmp, timeout=timeout)


__all__ = ["EXPECTED", "RO", "RW", "cli_python", "dead_url", "run_cli", "running_api", "write_config"]
