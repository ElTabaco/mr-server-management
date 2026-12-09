"""Tests for the test PostgreSQL harness (tests/pgharness.py, tests/conftest.py, scripts/dev-postgres.sh)."""

import os
import re
import stat
from pathlib import Path

import pgharness
import psycopg
import pytest
from _pytest._io.saferepr import saferepr
from psycopg import conninfo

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


def test_pg_libraries_only_reach_the_child_env():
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


def test_children_receive_the_redacting_env_object(monkeypatch):
    seen = {}

    def fake_run(argv, env=None, **kwargs):
        seen["env"] = env
        return pgharness.subprocess.CompletedProcess(argv, 0, "", "")

    monkeypatch.setattr(pgharness.subprocess, "run", fake_run)
    pgharness._run(["true"], pgharness.child_env("/opt/x/pg18/usr/lib/postgresql/18/bin", base={}))
    assert "<child env" in repr(seen["env"]), "the child env must reach subprocess unwrapped from _Env"


# ---------------------------------------------------------------- DSN secrets (B1:a4)

_PW = "s3cr" + "et-pw:x\\y"


def test_dsn_passwords_move_into_a_private_passfile(tmp_path):
    raw = conninfo.make_conninfo(
        host="db.example.invalid", port="5433", user="ci", dbname="postgres", password=_PW
    )
    server = pgharness.Server(raw)
    try:
        assert "s3cr" not in server.admin_dsn
        passfile = conninfo.conninfo_to_dict(server.admin_dsn)["passfile"]
        assert stat.S_IMODE(os.stat(passfile).st_mode) == 0o600
        line = Path(passfile).read_text(encoding="utf-8").strip()
        assert line == "db.example.invalid:5433:*:ci:" + _PW.replace("\\", "\\\\").replace(":", "\\:")
        derived = conninfo.make_conninfo(server.admin_dsn, dbname="other")
        assert "s3cr" not in derived and "s3cr" not in saferepr(derived)
    finally:
        server.close()
    assert not os.path.exists(passfile)


def test_raw_dsn_never_renders_through_resolve_mode_or_start_server(monkeypatch):
    # B3:r8 (B1:a4 residual): the raw MSM_TEST_DSN travels as a redacting str, so a failing frame of
    # resolve_mode()/start_server()/Server() shows a placeholder, never the password.
    raw = conninfo.make_conninfo(host="db.example.invalid", user="ci", dbname="postgres", password=_PW)
    mode, value = pgharness.resolve_mode({"MSM_TEST_DSN": raw})
    assert mode == "dsn" and value == raw
    assert "s3cr" not in repr(value) and "s3cr" not in saferepr(value)
    seen = {}

    class Boom(pgharness.Server):
        def __init__(self, admin_dsn, cluster=None):
            seen["arg"] = admin_dsn
            raise RuntimeError("boom")

    monkeypatch.setattr(pgharness, "Server", Boom)
    with pytest.raises(RuntimeError):
        pgharness.start_server(mode, value)
    assert "s3cr" not in repr(seen["arg"])


def test_dsn_without_password_is_kept_as_is():
    server = pgharness.Server("host=/tmp/s port=5432 user=u dbname=postgres")
    assert "passfile" not in server.admin_dsn
    server.close()


# ---------------------------------------------------------------- dev-postgres.sh (B1:r2, r4, r5, a3)


def _dev_install_root() -> Path:
    mode, value = pgharness.resolve_mode(os.environ)
    if mode != "temp" or not value:
        pytest.skip("dev-postgres install is only checked in PG_BIN mode (CI uses MSM_TEST_DSN)")
    return pgharness.install_root(value)


def test_dev_postgres_env_prints_only_pg_vars():
    out = pgharness.dev_postgres("env", root=_dev_install_root())
    lines = [line for line in out.splitlines() if line.strip()]
    assert lines, "env printed nothing"
    for line in lines:
        assert re.fullmatch(r"export (PG_BIN|MSM_TEST_DSN)=\S+", line), line
    for name in GUARD_VARS + ("MSM_RUN_TOOL_CHILD", "MSM_EXTRA_LIVE_PATHS"):
        assert name not in out


def test_dev_postgres_status_reports_major_18():
    assert re.search(r"PostgreSQL\)? 18\.\d+", pgharness.dev_postgres("status", root=_dev_install_root()))


def test_dev_postgres_honours_msm_pg_root(tmp_path):
    with pytest.raises(RuntimeError, match="not installed"):
        pgharness.dev_postgres("status", root=tmp_path / "nothing-here")


def _pins() -> list[list[str]]:
    text = pgharness.DEV_POSTGRES.read_text(encoding="utf-8")
    block = text.split("# BEGIN PINS", 1)[1].split("# END PINS", 1)[0]
    return [line.strip().strip('"').split() for line in block.splitlines() if line.strip().startswith('"')]


def test_dev_postgres_pins_version_and_sha256_of_every_package():
    pins = _pins()
    names = {"postgresql-18", "postgresql-client-18", "libpq5", "libnuma1", "libicu76", "liburing2"}
    assert {p[0] for p in pins} == names and len(pins) == len(names)
    for pkg, version, repo, path, sha in pins:
        assert repo in ("pgdg", "debian")
        assert path.startswith("pool/main/") and path.endswith(f"/{pkg}_{version}_amd64.deb")
        assert re.fullmatch(r"[0-9a-f]{64}", sha)
    assert next(p for p in pins if p[0] == "postgresql-18")[1].startswith("18.")


def test_dev_postgres_downloads_https_only():
    code = [
        line
        for line in pgharness.DEV_POSTGRES.read_text(encoding="utf-8").splitlines()
        if not line.lstrip().startswith("#")
    ]
    curls = [line for line in code if re.search(r"\bcurl\b", line)]
    assert curls
    for line in curls:
        assert "--proto =https" in line and "--proto-redir =https" in line, line
    assert not any("http://" in line for line in code)
    assert not any("Release" in line for line in code), "unsigned Release indexes are no trust root"


def test_installed_marker_matches_the_pins():
    marker = _dev_install_root() / ".installed"
    pinned = {(p[0], p[1], p[4]) for p in _pins()}
    assert {tuple(line.split()) for line in marker.read_text(encoding="utf-8").splitlines()} == pinned


def test_dsn_password_reads_the_passfile_entry_of_a_dsn(tmp_path):
    """T56 CI round 2: env-configured children (python -m msm_api.migrate) need the password itself; under CI
    the DSN carries only passfile=, and a placeholder password overrode the passfile."""
    pw = "pw:with\\colon"
    passfile = tmp_path / "pgpass"
    passfile.write_text(
        "other:1:*:x:nope\n127.0.0.1:5432:*:msm_admin:" + pw.replace("\\", "\\\\").replace(":", "\\:") + "\n",
        encoding="utf-8",
    )
    dsn = f"host=127.0.0.1 port=5432 user=msm_admin dbname=msm_test passfile={passfile}"
    assert pgharness.dsn_password(dsn) == pw
    assert pgharness.dsn_password("host=/tmp/sock user=msm_admin dbname=x") is None
