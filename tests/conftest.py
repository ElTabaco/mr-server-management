"""Shared fixtures.

Session start, in this order (nothing here sets os.environ, reads or hashes a live file):
1. c3-e1: fail when the inherited env carries the guard env without MSM_RUN_TOOL_CHILD=1
   (= a shell exported it).
2. Install the in-process live-file guard in forbid mode (plan 1.10, T25).
3. Session probe: every interpreter in use must refuse a live write with exit 97 through run_tool
   (fail closed).
4. PostgreSQL (T02): MSM_TEST_DSN or a temp cluster from PG_BIN; no PG = the session FAILS
   (MSM_ALLOW_NO_PG=1 skips the PG tests explicitly).
"""

import os
import shutil
import tempfile
from pathlib import Path

import pgharness
import pytest
import subproc

from msm_inventory import safety


def pytest_sessionstart(session):
    problem = subproc.inherited_guard_env_problem(os.environ)
    if problem:
        pytest.exit(f"test-guard env exported: {problem}", returncode=pytest.ExitCode.USAGE_ERROR)
    safety.install_test_guard(forbid_live=True)
    probe_dir = tempfile.mkdtemp(prefix="msm-probe-")
    try:
        failures = subproc.probe_guard(Path(probe_dir), subproc.interpreters())
    finally:
        shutil.rmtree(probe_dir, ignore_errors=True)
    if failures:
        pytest.exit("guard probe failed: " + "; ".join(failures), returncode=pytest.ExitCode.INTERNAL_ERROR)
    try:
        pgharness.resolve_mode(os.environ)
    except pgharness.NoPostgres as exc:
        pytest.exit(str(exc), returncode=pytest.ExitCode.USAGE_ERROR)


@pytest.fixture(scope="session")
def pg_server():
    mode, value = pgharness.resolve_mode(os.environ)
    if mode == "none":
        pytest.skip("MSM_ALLOW_NO_PG=1: PostgreSQL tests skipped explicitly")
    server = pgharness.start_server(mode, value)
    yield server
    server.close()


@pytest.fixture
def fresh_db(pg_server):
    """DSN of a new, empty database; dropped after the test."""
    dsn = pg_server.create_db()
    yield dsn
    pg_server.drop_db(dsn)
