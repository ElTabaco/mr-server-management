"""Shared fixtures.

Session PostgreSQL (T02): MSM_TEST_DSN or a temp cluster from PG_BIN; no PG = the session FAILS
(MSM_ALLOW_NO_PG=1 skips the PG tests explicitly). Nothing here sets os.environ.
"""

import os

import pgharness
import pytest


def pytest_sessionstart(session):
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
