"""Tests for the test PostgreSQL harness (tests/pgharness.py, tests/conftest.py, scripts/dev-postgres.sh)."""

import os
import re

import pgharness
import psycopg
import pytest

GUARD_VARS = ("LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME", "PYTHONSTARTUP", "MSM_FORBID_LIVE")


def test_server_major_version_is_18(fresh_db):
    with psycopg.connect(fresh_db) as conn:
        num = int(conn.execute("SHOW server_version_num").fetchone()[0])
    assert num // 10000 == 18


def test_fresh_databases_are_isolated(pg_server):
    first, second = pg_server.create_db(), pg_server.create_db()
    try:
        with psycopg.connect(first, autocommit=True) as conn:
            conn.execute("CREATE TABLE only_here (id int)")
        with psycopg.connect(second) as conn:
            found = conn.execute("SELECT to_regclass('public.only_here')").fetchone()[0]
        assert found is None
    finally:
        pg_server.drop_db(first)
        pg_server.drop_db(second)


def test_fresh_db_fixture_gives_an_empty_database(fresh_db):
    with psycopg.connect(fresh_db) as conn:
        count = conn.execute(
            "SELECT count(*) FROM pg_tables WHERE schemaname NOT IN ('pg_catalog', 'information_schema')"
        ).fetchone()[0]
    assert count == 0


def test_resolve_mode_prefers_dsn_then_pg_bin():
    assert pgharness.resolve_mode({"MSM_TEST_DSN": "host=/x dbname=y", "PG_BIN": "/b"}) == (
        "dsn",
        "host=/x dbname=y",
    )
    assert pgharness.resolve_mode({"PG_BIN": "/b"}) == ("temp", "/b")


def test_resolve_mode_without_postgres_fails_unless_explicitly_allowed():
    with pytest.raises(pgharness.NoPostgres):
        pgharness.resolve_mode({})
    with pytest.raises(pgharness.NoPostgres):
        pgharness.resolve_mode({"MSM_ALLOW_NO_PG": "0"})
    assert pgharness.resolve_mode({"MSM_ALLOW_NO_PG": "1"}) == ("none", None)


def test_pg_libraries_only_reach_the_child_env(pg_server, tmp_path):
    pg_bin = "/opt/x/pg18/usr/lib/postgresql/18/bin"
    secret_name = "EXAMPLE_SUDO" + "_PASSWORD"
    base = {"PATH": "/usr/bin", "PYTHONPATH": "/leak", "LD_LIBRARY_PATH": "/old", secret_name: "x"}
    env = pgharness.child_env(pg_bin, base=base)
    assert secret_name not in env, "PG children must not inherit secrets"
    assert "<child env" in repr(env), "env values must never appear in tracebacks"
    assert env["LD_LIBRARY_PATH"].split(":") == [
        "/opt/x/pg18/usr/lib/x86_64-linux-gnu",
        "/opt/x/pg18/usr/lib/postgresql/18/lib",
    ]
    assert "PYTHONPATH" not in env
    for name in GUARD_VARS:
        assert name not in os.environ, f"{name} leaked into the test process env"


def test_dev_postgres_env_prints_only_pg_vars():
    out = pgharness.dev_postgres("env")
    lines = [line for line in out.splitlines() if line.strip()]
    assert lines, "env printed nothing"
    for line in lines:
        assert re.fullmatch(r"export (PG_BIN|MSM_TEST_DSN)=\S+", line), line
    for name in GUARD_VARS + ("MSM_RUN_TOOL_CHILD", "MSM_EXTRA_LIVE_PATHS"):
        assert name not in out


def test_dev_postgres_status_reports_major_18():
    assert re.search(r"PostgreSQL\)? 18\.\d+", pgharness.dev_postgres("status"))
