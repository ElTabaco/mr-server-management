"""T04: migration runner src/msm_api/migrate.py (plan 1.2 roles, 1.6 migrate entrypoint; a4, e10, a8)."""

import base64
import hashlib
import hmac
import os
import sys
import threading
import time
from pathlib import Path

import pgharness
import psycopg
import pytest
import subproc
from psycopg import conninfo, sql

from msm_api import migrate

ROLES = ("msm_app", "msm_grafana", "msm_backup")


def _connect(dsn):
    return psycopg.connect(dsn, autocommit=True)


def _write(d: Path, name: str, text: str) -> Path:
    d.mkdir(parents=True, exist_ok=True)
    p = d / name
    p.write_text(text, encoding="utf-8")
    return p


TRAIL = "CREATE TABLE trail (n serial PRIMARY KEY, version text NOT NULL);\n"


def _versions(conn):
    return [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]


def test_applies_files_in_version_order_once(fresh_db, tmp_path):
    mig = tmp_path / "migrations"
    _write(mig, "0010_ten.sql", "INSERT INTO trail(version) VALUES ('0010');\n")
    _write(mig, "0002_two.sql", "INSERT INTO trail(version) VALUES ('0002');\nSELECT 1;\n")
    _write(mig, "0001_one.sql", TRAIL + "INSERT INTO trail(version) VALUES ('0001');\n")
    _write(mig, "README.md", "not a migration\n")
    with _connect(fresh_db) as conn:
        assert migrate.apply(conn, mig) == ["0001", "0002", "0010"]
        assert [r[0] for r in conn.execute("SELECT version FROM trail ORDER BY n")] == [
            "0001",
            "0002",
            "0010",
        ]
        rows = conn.execute("SELECT version, checksum FROM schema_migrations ORDER BY version").fetchall()
        assert rows == [
            (v, hashlib.sha256(p.read_bytes()).hexdigest())
            for v, p in (
                ("0001", mig / "0001_one.sql"),
                ("0002", mig / "0002_two.sql"),
                ("0010", mig / "0010_ten.sql"),
            )
        ]


def test_rerun_is_a_noop(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", TRAIL)
    with _connect(fresh_db) as conn:
        migrate.apply(conn, mig)
        before = conn.execute("SELECT version, applied_at FROM schema_migrations").fetchall()
        assert migrate.apply(conn, mig) == []
        assert conn.execute("SELECT version, applied_at FROM schema_migrations").fetchall() == before


def test_tampered_applied_file_is_refused_before_anything_new_runs(fresh_db, tmp_path):
    mig = tmp_path / "m"
    first = _write(mig, "0001_one.sql", TRAIL)
    with _connect(fresh_db) as conn:
        migrate.apply(conn, mig)
        first.write_text(TRAIL + "-- edited\n")
        _write(mig, "0002_two.sql", "INSERT INTO trail(version) VALUES ('0002');\n")
        with pytest.raises(migrate.MigrationError, match="checksum mismatch: 0001"):
            migrate.apply(conn, mig)
        assert _versions(conn) == ["0001"]
        assert conn.execute("SELECT count(*) FROM trail").fetchone()[0] == 0


def test_applied_version_missing_on_disk_is_refused(fresh_db, tmp_path):
    mig = tmp_path / "m"
    first = _write(mig, "0001_one.sql", TRAIL)
    with _connect(fresh_db) as conn:
        migrate.apply(conn, mig)
        first.unlink()
        with pytest.raises(migrate.MigrationError, match="0001"):
            migrate.apply(conn, mig)


@pytest.mark.parametrize("name", ["1_short.sql", "0001-dash.sql", "0001_UPPER.sql", "0001_x.SQL.sql"])
def test_badly_named_sql_file_is_refused(fresh_db, tmp_path, name):
    mig = tmp_path / "m"
    _write(mig, name, "SELECT 1;\n")
    with _connect(fresh_db) as conn, pytest.raises(migrate.MigrationError):
        migrate.apply(conn, mig)


def test_duplicate_version_is_refused(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_a.sql", "SELECT 1;\n")
    _write(mig, "0001_b.sql", "SELECT 1;\n")
    with _connect(fresh_db) as conn, pytest.raises(migrate.MigrationError, match="duplicate"):
        migrate.apply(conn, mig)


def test_failing_file_is_fully_rolled_back(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", TRAIL)
    _write(
        mig,
        "0002_bad.sql",
        "CREATE TABLE half (x int);\nINSERT INTO trail(version) VALUES ('0002');\nSELECT 1/0;\n",
    )
    with _connect(fresh_db) as conn:
        with pytest.raises(migrate.MigrationError, match="0002"):
            migrate.apply(conn, mig)
        assert _versions(conn) == ["0001"]
        assert conn.execute("SELECT to_regclass('half')").fetchone()[0] is None
        assert conn.execute("SELECT count(*) FROM trail").fetchone()[0] == 0
        # the advisory lock was released: another session can take it at once
        with _connect(fresh_db) as other:
            assert other.execute("SELECT pg_try_advisory_lock(4242)").fetchone()[0] is True


class FailBookkeeping:
    """Connection proxy whose schema_migrations INSERT fails (a crash between body and bookkeeping)."""

    def __init__(self, conn):
        self._conn = conn

    def execute(self, query, params=None, **kw):
        if isinstance(query, str) and query.startswith(
            ("INSERT INTO schema_migrations", "INSERT INTO public.schema_migrations")
        ):
            raise psycopg.OperationalError("simulated crash before bookkeeping")
        return self._conn.execute(query, params, **kw)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def test_body_and_its_schema_migrations_row_commit_together(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", TRAIL)
    with _connect(fresh_db) as conn:
        with pytest.raises(migrate.MigrationError, match="0001"):
            migrate.apply(FailBookkeeping(conn), mig)
        assert conn.execute("SELECT to_regclass('trail')").fetchone()[0] is None
        assert migrate.apply(conn, mig) == ["0001"]  # a rerun applies it cleanly


def test_non_autocommit_connection_is_refused(fresh_db, tmp_path):
    with psycopg.connect(fresh_db) as conn, pytest.raises(migrate.MigrationError, match="autocommit"):
        migrate.apply(conn, tmp_path)


def test_concurrent_appliers_serialise(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(
        mig,
        "0001_slow.sql",
        "CREATE TABLE slow (x int);\nSELECT pg_sleep(0.4);\nINSERT INTO slow VALUES (1);\n",
    )
    _write(mig, "0002_more.sql", "INSERT INTO slow VALUES (2);\n")
    results, errors = [], []

    def run():
        try:
            with _connect(fresh_db) as conn:
                results.append(migrate.apply(conn, mig))
        except Exception as exc:  # noqa: BLE001
            errors.append(repr(exc))

    threads = [threading.Thread(target=run) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(30)
    assert errors == []
    assert sorted(results, key=len) == [[], [], ["0001", "0002"]]
    with _connect(fresh_db) as conn:
        assert [r[0] for r in conn.execute("SELECT x FROM slow ORDER BY x")] == [1, 2]


# ---------------------------------------------------------------- SCRAM role passwords (a4)

ROLE_SQL = "".join(
    f"DO $$ BEGIN IF NOT EXISTS (SELECT FROM pg_roles WHERE rolname = '{r}') "
    f"THEN CREATE ROLE {r} LOGIN; END IF; END $$;\n"
    for r in ROLES
)


@pytest.fixture
def roles(pg_server):
    yield
    with _connect(pg_server.admin_dsn) as conn:
        for r in ROLES:
            conn.execute(sql.SQL("DROP ROLE IF EXISTS {}").format(sql.Identifier(r)))


@pytest.fixture
def password_auth(pg_server):
    """Temp cluster: scram-sha-256 for the three roles (the test user keeps trust); restored after."""
    cluster = pg_server.cluster
    if cluster is None:
        yield False
        return
    hba = cluster.data / "pg_hba.conf"
    original = hba.read_text()
    hba.write_text(f"local all {','.join(ROLES)} scram-sha-256\n" + original)
    with _connect(pg_server.admin_dsn) as conn:
        conn.execute("SELECT pg_reload_conf()")
    time.sleep(0.2)
    yield True
    hba.write_text(original)
    with _connect(pg_server.admin_dsn) as conn:
        conn.execute("SELECT pg_reload_conf()")


class Recorder:
    """Connection proxy that records every statement and parameter apply() sends."""

    def __init__(self, conn):
        self._conn = conn
        self.seen = []

    def execute(self, query, params=None, **kw):
        text = query.as_string(self._conn) if isinstance(query, sql.Composable) else str(query)
        self.seen.append(text + " " + repr(params))
        return self._conn.execute(query, params, **kw)

    def __getattr__(self, name):
        return getattr(self._conn, name)


def _scram_matches(verifier: str, password: str) -> bool:
    head, keys = verifier.split("$", 1)[1].split("$")
    iterations, salt = head.split(":")
    stored, server = keys.split(":")
    salted = hashlib.pbkdf2_hmac("sha256", password.encode(), base64.b64decode(salt), int(iterations))
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    return (
        base64.b64decode(stored) == hashlib.sha256(client_key).digest()
        and base64.b64decode(server) == hmac.new(salted, b"Server Key", "sha256").digest()
    )


def test_role_passwords_are_scram_verifiers_and_plaintext_never_sent(
    fresh_db, tmp_path, roles, password_auth
):
    mig = tmp_path / "m"
    _write(mig, "0001_roles.sql", ROLE_SQL)
    passwords = {
        r: base64.urlsafe_b64encode(os.urandom(24)).decode() for r in ROLES
    }  # throwaway, run time only
    with _connect(fresh_db) as conn:
        rec = Recorder(conn)
        migrate.apply(rec, mig, role_passwords=passwords)
        rows = dict(
            conn.execute("SELECT rolname, rolpassword FROM pg_authid WHERE rolname = ANY(%s)", (list(ROLES),))
        )
    for r in ROLES:
        assert rows[r].startswith("SCRAM-SHA-256$4096:")
        assert _scram_matches(rows[r], passwords[r])
        assert not _scram_matches(rows[r], passwords[r] + "x")
    captured = "\n".join(rec.seen)
    assert "ALTER ROLE" in captured
    for pw in passwords.values():
        assert pw not in captured
    login = conninfo.make_conninfo(fresh_db, user="msm_app", password=passwords["msm_app"])
    with psycopg.connect(login) as c:
        assert c.execute("SELECT current_user").fetchone()[0] == "msm_app"
    if password_auth:
        bad = conninfo.make_conninfo(fresh_db, user="msm_app", password=passwords["msm_app"] + "x")
        with pytest.raises(psycopg.OperationalError):
            psycopg.connect(bad)


def test_two_verifiers_for_one_password_differ_by_salt():
    a, b = migrate.scram_verifier("pw-example-123"), migrate.scram_verifier("pw-example-123")
    assert a != b and _scram_matches(a, "pw-example-123") and _scram_matches(b, "pw-example-123")


@pytest.mark.parametrize("bad", ["", "tab\tpw", "ünïcode-pw"])
def test_unusable_passwords_are_refused(bad):
    with pytest.raises(migrate.MigrationError):
        migrate.scram_verifier(bad)


def test_password_for_unknown_or_missing_role_is_refused(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_x.sql", "SELECT 1;\n")
    with _connect(fresh_db) as conn:
        with pytest.raises(migrate.MigrationError, match="unknown role"):
            migrate.apply(conn, mig, role_passwords={"msm_admin": "pw-example-123"})
        conn.execute("DROP ROLE IF EXISTS msm_backup")
        with pytest.raises(migrate.MigrationError, match="does not exist"):
            migrate.apply(conn, mig, role_passwords={"msm_backup": "pw-example-123"})


# ---------------------------------------------------------------- entrypoint: python -m msm_api.migrate


def _entry_env(dsn: str, mig: Path, **extra) -> dict:
    p = conninfo.conninfo_to_dict(dsn)
    env = {
        "MSM_DB_HOST": str(p.get("host", "")),
        "MSM_DB_PORT": str(p.get("port", "5432")),
        "MSM_DB_NAME": str(p["dbname"]),
        "MSM_DB_ADMIN_USER": str(p["user"]),
        # the DSN's password or its passfile entry (CI: password auth, passfile only); trust needs none
        "MSM_DB_ADMIN_PASSWORD": pgharness.dsn_password(dsn) or "unused-under-trust",
        "MSM_MIGRATIONS_DIR": str(mig),
    }
    env.update(extra)
    return env


def _entry(env, tmp_path, timeout=60):
    return subproc.run_tool(
        "python", [sys.executable, "-m", "msm_api.migrate"], env, tmp_path, timeout=timeout
    )


def test_entrypoint_applies_and_reruns(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", TRAIL)
    env = _entry_env(fresh_db, mig)
    res = _entry(env, tmp_path)
    assert res.returncode == 0, res.stderr
    assert "applied 1" in res.stderr
    res = _entry(env, tmp_path)
    assert res.returncode == 0 and "applied 0" in res.stderr
    assert env["MSM_DB_ADMIN_PASSWORD"] not in res.stdout + res.stderr


def test_entrypoint_sets_role_passwords_from_env(fresh_db, tmp_path, roles):
    mig = tmp_path / "m"
    _write(mig, "0001_roles.sql", ROLE_SQL)
    pws = {r: base64.urlsafe_b64encode(os.urandom(24)).decode() for r in ROLES}
    env = _entry_env(fresh_db, mig, **{f"MSM_DB_{r.split('_')[1].upper()}_PASSWORD": pws[r] for r in ROLES})
    res = _entry(env, tmp_path)
    assert res.returncode == 0, res.stderr
    assert all(pw not in res.stdout + res.stderr for pw in pws.values())
    with _connect(fresh_db) as conn:
        for r in ROLES:
            (v,) = conn.execute("SELECT rolpassword FROM pg_authid WHERE rolname = %s", (r,)).fetchone()
            assert _scram_matches(v, pws[r])


def test_entrypoint_checksum_mismatch_exits_1(fresh_db, tmp_path):
    mig = tmp_path / "m"
    f = _write(mig, "0001_one.sql", TRAIL)
    env = _entry_env(fresh_db, mig)
    assert _entry(env, tmp_path).returncode == 0
    f.write_text(TRAIL + "-- tampered\n")
    res = _entry(env, tmp_path)
    assert res.returncode == 1 and "checksum mismatch" in res.stderr


def test_entrypoint_missing_config_exits_2(tmp_path):
    res = _entry({"MSM_DB_HOST": str(tmp_path)}, tmp_path)
    assert res.returncode == 2
    assert "MSM_MIGRATIONS_DIR" in res.stderr or "MSM_DB_" in res.stderr


def test_entrypoint_db_unreachable_retries_then_exits_1_within_the_wait_limit(tmp_path):
    nosock = tmp_path / "no-socket-here"
    nosock.mkdir()
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", "SELECT 1;\n")
    env = {
        "MSM_DB_HOST": str(nosock),  # a unix-socket dir without a server: no network contact
        "MSM_DB_PORT": "5432",
        "MSM_DB_NAME": "msm",
        "MSM_DB_ADMIN_USER": "msm_admin",
        "MSM_DB_ADMIN_PASSWORD": "unused-example",
        "MSM_MIGRATIONS_DIR": str(mig),
        "MSM_MIGRATE_WAIT_SECONDS": "2",
    }
    start = time.monotonic()
    res = _entry(env, tmp_path)
    elapsed = time.monotonic() - start
    assert res.returncode == 1
    assert res.stderr.count("database not reachable") >= 2
    assert "giving up after" in res.stderr
    assert 1.5 <= elapsed < 8


def test_wait_for_db_backoff_is_bounded_by_the_wait_limit():
    now = [0.0]
    sleeps = []

    def clock():
        return now[0]

    def sleep(s):
        sleeps.append(s)
        now[0] += s

    def connect(timeout):
        now[0] += 0.1
        raise psycopg.OperationalError("down")

    with pytest.raises(migrate.MigrationError, match="giving up"):
        migrate.wait_for_db(connect, wait_seconds=12, sleep=sleep, clock=clock, log=lambda m: None)
    assert sleeps and all(0 < s <= 5 for s in sleeps)
    assert now[0] <= 12 + 0.1 + 1e-9
    assert len(sleeps) >= 3


def test_wait_for_db_returns_the_first_working_connection():
    attempts = []

    def connect(timeout):
        attempts.append(timeout)
        if len(attempts) < 3:
            raise psycopg.OperationalError("down")
        return "conn"

    assert (
        migrate.wait_for_db(
            connect, wait_seconds=60, sleep=lambda s: None, clock=lambda: 0.0, log=lambda m: None
        )
        == "conn"
    )
    assert len(attempts) == 3


def test_no_role_suffix_mechanism():
    src = Path(migrate.__file__).read_text()
    assert "MSM_ROLE_SUFFIX" not in src
    assert migrate.ROLE_PASSWORD_ENV == {
        "msm_app": "MSM_DB_APP_PASSWORD",
        "msm_grafana": "MSM_DB_GRAFANA_PASSWORD",
        "msm_backup": "MSM_DB_BACKUP_PASSWORD",
    }


# ---------------------------------------------------------------- B2 rework (m1, m2, m3, r8)


def test_a_held_advisory_lock_times_out_instead_of_hanging(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", TRAIL)
    with _connect(fresh_db) as holder, _connect(fresh_db) as conn:
        holder.execute("SELECT pg_advisory_lock(%s)", (migrate.ADVISORY_LOCK,))
        start = time.monotonic()
        with pytest.raises(migrate.MigrationError, match="advisory lock"):
            migrate.apply(conn, mig, lock_wait_seconds=1.0)
        assert time.monotonic() - start < 10
        assert conn.execute("SELECT to_regclass('trail')").fetchone()[0] is None


def test_a_pending_version_below_the_highest_applied_one_is_refused(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", TRAIL)
    _write(mig, "0004_four.sql", "SELECT 1;\n")
    with _connect(fresh_db) as conn:
        migrate.apply(conn, mig)
        _write(mig, "0003_late.sql", "SELECT 1;\n")
        with pytest.raises(migrate.MigrationError, match="out of order"):
            migrate.apply(conn, mig)
        assert _versions(conn) == ["0001", "0004"]


@pytest.mark.parametrize(
    "stmt",
    [
        "BEGIN;",
        "COMMIT;",
        "ROLLBACK;",
        "END TRANSACTION;",
        "SELECT 1; COMMIT;",
        "START TRANSACTION;",
        "savepoint x;",
    ],
)
def test_transaction_control_in_a_file_is_refused(fresh_db, tmp_path, stmt):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", f"{stmt}\n" + TRAIL)
    with _connect(fresh_db) as conn:
        with pytest.raises(migrate.MigrationError, match="transaction control"):
            migrate.apply(conn, mig)
        assert conn.execute("SELECT to_regclass('trail')").fetchone()[0] is None


def test_non_utf8_file_is_a_migration_error(fresh_db, tmp_path):
    mig = tmp_path / "m"
    mig.mkdir()
    (mig / "0001_one.sql").write_bytes(b"SELECT '\xff';\n")
    with _connect(fresh_db) as conn, pytest.raises(migrate.MigrationError, match="UTF-8"):
        migrate.apply(conn, mig)


def test_schema_migrations_is_schema_qualified_and_search_path_pinned(fresh_db, tmp_path):
    mig = tmp_path / "m"
    _write(mig, "0001_one.sql", TRAIL)
    with _connect(fresh_db) as conn:
        conn.execute("CREATE SCHEMA evil")
        conn.execute(
            "CREATE TABLE evil.schema_migrations"
            " (version text PRIMARY KEY, checksum text, applied_at timestamptz)"
        )
        conn.execute("SET search_path = evil, public")
        migrate.apply(conn, mig)
        assert conn.execute("SELECT count(*) FROM evil.schema_migrations").fetchone()[0] == 0
        assert conn.execute("SELECT count(*) FROM public.schema_migrations").fetchone()[0] == 1


@pytest.mark.parametrize("wait", ["nan", "inf", "-1", "-inf"])
def test_entrypoint_non_finite_or_negative_wait_exits_2(tmp_path, wait):
    env = {
        "MSM_DB_HOST": "192.0.2.1",
        "MSM_DB_ADMIN_USER": "x",
        "MSM_DB_ADMIN_PASSWORD": "x",
        "MSM_MIGRATIONS_DIR": str(tmp_path),
        "MSM_MIGRATE_WAIT_SECONDS": wait,
    }
    assert migrate.main(env) == 2


def test_wait_for_db_fails_fast_on_authentication_errors():
    calls = []

    class AuthFailed(psycopg.OperationalError):
        sqlstate = "28P01"

    def connect(timeout):
        calls.append(timeout)
        raise AuthFailed("password authentication failed")

    with pytest.raises(migrate.MigrationError, match="authentication"):
        migrate.wait_for_db(connect, wait_seconds=300, sleep=lambda s: None, log=lambda m: None)
    assert len(calls) == 1
