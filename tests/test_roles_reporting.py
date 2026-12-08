"""T08: migrations/0004_roles_reporting.sql - roles, grants, reporting views, msm_find_mentions (a6, a7)."""

import contextlib

import factories as f
import pytest
from psycopg import errors
from psycopg.types.json import Jsonb

VIEWS = {
    "hosts",
    "groups",
    "lock_state",
    "lock_audit_recent",
    "services",
    "events_recent",
    "llm_servers",
    "exceptions",
    "backup_runs",
    "gaps",
}
ROLES = ("msm_app", "msm_grafana", "msm_backup")
PLANTED = "mr-omicron" + "-server"  # synthetic, assembled at run time


@pytest.fixture
def db(fresh_db):
    with f.migrated(fresh_db) as conn:
        yield conn


@contextlib.contextmanager
def as_role(conn, role):
    conn.execute(f"SET ROLE {role}")
    try:
        yield conn
    finally:
        conn.execute("RESET ROLE")


def _public_tables(conn):
    return sorted(r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))


def _sample(conn):
    gid = f.group(conn, "cluster")
    hid = f.host(conn, "mr-alpha-server", group_id=gid)
    f.alias(conn, hid, "mr-alpha")
    f.interface(conn, hid, ip="192.0.2.10", mac="00:00:5e:00:53:10", is_primary=True)
    conn.execute("INSERT INTO host_lock (host_id, state) VALUES (%s, 'LOCKED')", (hid,))
    return hid


# ---------------------------------------------------------------- roles


def test_roles_exist_without_elevated_attributes(db):
    rows = db.execute(
        "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles"
        " WHERE rolname = ANY(%s)",
        (list(ROLES),),
    ).fetchall()
    assert sorted(r[0] for r in rows) == sorted(ROLES)
    assert all(r[1:] == (False, False, False, False) for r in rows)


def test_grafana_role_settings_are_read_only_with_a_timeout(db):
    settings = db.execute(
        "SELECT unnest(setconfig) FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole"
        " WHERE r.rolname = 'msm_grafana' AND s.setdatabase = 0"
    ).fetchall()
    flat = {r[0] for r in settings}
    assert "default_transaction_read_only=on" in flat
    assert "statement_timeout=5s" in flat


def test_migration_reapplies_cleanly_in_a_second_database(db, pg_server):
    other = pg_server.create_db()
    try:
        with f.migrated(other) as conn:
            assert conn.execute("SELECT count(*) FROM schema_migrations").fetchone()[0] >= 4
    finally:
        pg_server.drop_db(other)


# ---------------------------------------------------------------- grafana


def test_grafana_reads_every_reporting_view(db):
    _sample(db)
    views = {r[0] for r in db.execute("SELECT viewname FROM pg_views WHERE schemaname = 'reporting'")}
    assert views == VIEWS
    with as_role(db, "msm_grafana"):
        for view in sorted(VIEWS):
            db.execute(f"SELECT * FROM reporting.{view}").fetchall()


def test_grafana_cannot_read_base_tables_call_mentions_or_write(db):
    _sample(db)
    with as_role(db, "msm_grafana"):
        for table in _public_tables(db):
            with pytest.raises(errors.InsufficientPrivilege):
                db.execute(f"SELECT 1 FROM public.{table} LIMIT 1")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("SELECT * FROM msm_find_mentions('mr-alpha')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("INSERT INTO host_group (name) VALUES ('x')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("CREATE TABLE reporting.x (id int)")


# ---------------------------------------------------------------- app


def test_app_has_dml_through_the_factories_and_triggers(db):
    with as_role(db, "msm_app"):
        hid = _sample(db)
        f.hardware(db, hid, cpu="example-cpu-1")
        f.ssh_option(db, hid, "User", "svcuser")
        f.service(db, "example-api", namespace="example", port=8080)
        db.execute("UPDATE host SET role = 'node' WHERE id = %s", (hid,))
        db.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
        db.execute("DELETE FROM host WHERE id = %s", (hid,))
        assert db.execute("SELECT * FROM msm_find_mentions('mr-alpha-server')").fetchall() == []


def test_app_cannot_create_tables_or_touch_migration_state(db):
    with as_role(db, "msm_app"):
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("CREATE TABLE public.x (id int)")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("DELETE FROM schema_migrations")


def test_app_cannot_write_lock_settings_even_with_the_migration_guc(db):
    with as_role(db, "msm_app"), pytest.raises(errors.CheckViolation), db.transaction():
        db.execute("SET LOCAL msm.migrating = 'on'")
        db.execute("UPDATE setting SET value = '2' WHERE key = 'lock.version'")


# ---------------------------------------------------------------- backup


def test_backup_reads_every_table_and_inserts_only_backup_runs(db):
    hid = _sample(db)
    with as_role(db, "msm_backup"):
        for table in _public_tables(db):
            db.execute(f"SELECT * FROM public.{table}").fetchall()
        db.execute("INSERT INTO backup_run (started_at, status, file_name) VALUES (now(), 'ok', 'msm.dump')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("UPDATE host SET role = 'x' WHERE id = %s", (hid,))
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("INSERT INTO host_group (name) VALUES ('x')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("DELETE FROM backup_run")


# ---------------------------------------------------------------- privileges by default (a7)


def test_functions_are_not_executable_by_public_now_or_by_default(db):
    public_exec = db.execute(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname = 'public' AND has_function_privilege('msm_grafana', p.oid, 'EXECUTE')"
    ).fetchone()[0]
    assert public_exec == 0
    db.execute("CREATE FUNCTION public.later_fn() RETURNS int LANGUAGE sql RETURN 1")
    db.execute("CREATE TABLE public.later_table (id int)")
    assert db.execute(
        "SELECT has_function_privilege('msm_grafana', 'public.later_fn()', 'EXECUTE')"
    ).fetchone() == (False,)
    assert db.execute(
        "SELECT has_function_privilege('msm_app', 'public.later_fn()', 'EXECUTE')"
    ).fetchone() == (True,)
    assert db.execute("SELECT has_table_privilege('msm_app', 'public.later_table', 'INSERT')").fetchone() == (
        True,
    )
    assert db.execute(
        "SELECT has_table_privilege('msm_grafana', 'public.later_table', 'SELECT')"
    ).fetchone() == (False,)


# ---------------------------------------------------------------- mentions + gaps


def test_find_mentions_finds_a_planted_name_everywhere_it_hides(db):
    hid = _sample(db)
    f.event(db, hid, kind="rename", detail={"old": PLANTED, "new": "mr-alpha-server"})
    db.execute(
        "INSERT INTO lock_exception (id, fields) VALUES ('example-review', %s)",
        (Jsonb({"preferred_for_review": PLANTED, "purpose": "x"}),),
    )
    db.execute(
        "UPDATE host_group SET vault_intro = %s WHERE name = 'cluster'", ([f"Runs next to {PLANTED}."],)
    )
    db.execute(
        "INSERT INTO lock_audit (ts_text, action, host_text, source, natural_key)"
        " VALUES ('t', 'unlock', %s, 'import', %s)",
        (PLANTED, "e" * 64 + ":1"),
    )
    found = {
        (r[0], r[2], r[3])
        for r in db.execute("SELECT tbl, row_ref, field, kind FROM msm_find_mentions(%s)", (PLANTED,))
    }
    assert ("event", "detail", "history") in found
    assert ("lock_exception", "fields", "structured") in found
    assert ("host_group", "vault_intro", "free_text") in found
    assert ("lock_audit", "host_text", "history") in found


def test_find_mentions_matches_whole_names_and_ips_only(db):
    _sample(db)
    by_term = lambda t: {(r[0], r[2]) for r in db.execute("SELECT * FROM msm_find_mentions(%s)", (t,))}  # noqa: E731
    assert ("host", "name") in by_term("mr-alpha-server")
    assert ("host", "name") in by_term("MR-ALPHA-SERVER")
    assert ("host_alias", "alias") in by_term("mr-alpha")
    assert ("host", "name") not in by_term("mr-alpha")
    assert ("network_interface", "ip") in by_term("192.0.2.10")
    assert by_term("192.0.2.1") == set()
    assert by_term("alpha") == set()
    with pytest.raises(errors.InvalidParameterValue):
        db.execute("SELECT * FROM msm_find_mentions('  ')")


def test_gaps_list_missing_required_facts(db):
    hid = _sample(db)
    gaps = {r[0] for r in db.execute("SELECT fact FROM reporting.gaps WHERE host = 'mr-alpha-server'")}
    assert {"hardware.cpu", "os.kernel", "storage>=1"} <= gaps
    assert "interface.mac" not in gaps
    f.hardware(db, hid, cpu="example-cpu-1")
    f.storage(db, hid, mount="/srv")
    gaps = {r[0] for r in db.execute("SELECT fact FROM reporting.gaps WHERE host = 'mr-alpha-server'")}
    assert "hardware.cpu" not in gaps and "storage>=1" not in gaps and "os.kernel" in gaps
