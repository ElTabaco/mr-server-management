"""P2-D9: migrations/0007_reporting_os.sql - the view reporting.os (one row per host: host, group_name,
os_name, os_version, kernel, arch) with SELECT for msm_grafana, for the one-table Grafana page.

Tested on a database migrated to 0006 that holds data (hosts with and without os_info, two groups), then 0007
applied on top; and once more by hand (re-runnable). Append-only: no existing view changes.
"""

import contextlib
import shutil

import factories as f
import psycopg
import pytest

from msm_api import migrate

OS_COLUMNS = ["host", "group_name", "os_name", "os_version", "kernel", "arch"]
OLD_VIEWS = (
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
    "hardware",
    "disks",
    "storage",
)


@contextlib.contextmanager
def _migrated_to(dsn, tmp_path, last: str):
    mig = tmp_path / f"migrations-{last}"
    mig.mkdir()
    for path in sorted(f.MIGRATIONS.glob("*.sql")):
        if path.name[:4] <= last:
            shutil.copy(path, mig / path.name)
    with psycopg.connect(dsn, autocommit=True) as conn:
        migrate.apply(conn, mig)
        yield conn


def _view_defs(conn) -> dict:
    return dict(
        conn.execute(
            "SELECT viewname, definition FROM pg_views WHERE schemaname = 'reporting' AND viewname = ANY(%s)",
            (list(OLD_VIEWS),),
        )
    )


def _grafana_rows(conn) -> list:
    conn.execute("SET ROLE msm_grafana")
    try:
        return conn.execute("SELECT * FROM reporting.os ORDER BY host").fetchall()
    finally:
        conn.execute("RESET ROLE")


@pytest.fixture
def before_0007(fresh_db, tmp_path):
    """A 0006 database with data, then 0007 applied on top."""
    with _migrated_to(fresh_db, tmp_path, "0006") as conn:
        assert conn.execute("SELECT to_regclass('reporting.os')").fetchone()[0] is None
        cluster = f.group(conn, "cluster")
        storage = f.group(conn, "storage")
        alpha = f.host(conn, "mr-alpha-server", group_id=cluster)
        f.os_info(
            conn, alpha, os_name="Debian GNU/Linux", os_version="13", kernel="6.12.0-1-amd64", arch="x86_64"
        )
        gamma = f.host(conn, "mr-gamma-nas", group_id=storage, entity_type="nas")
        f.os_info(conn, gamma, os_name="Example NAS OS", kernel="5.10.0")  # no version, no arch
        f.host(conn, "mr-eta-device", group_id=storage, entity_type="device")  # no os_info at all
        defs = _view_defs(conn)
        applied = migrate.apply(conn, f.MIGRATIONS)
        yield conn, {"alpha": alpha, "gamma": gamma}, defs, applied


def test_0007_is_applied_on_top_of_0006(before_0007):
    conn, _ids, _defs, applied = before_0007
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert versions.index("0007") == versions.index("0006") + 1  # later migrations (0008+) may follow
    assert "0007" in applied


def test_the_os_view_has_exactly_the_planned_columns(before_0007):
    conn, _ids, _defs, _applied = before_0007
    cols = conn.execute(
        "SELECT column_name, data_type FROM information_schema.columns"
        " WHERE table_schema = 'reporting' AND table_name = 'os' ORDER BY ordinal_position"
    ).fetchall()
    assert [c[0] for c in cols] == OS_COLUMNS
    assert {c[1] for c in cols} == {"text"}


def test_the_grafana_role_reads_one_row_per_host_hosts_without_os_info_too(before_0007):
    conn, _ids, _defs, _applied = before_0007
    assert _grafana_rows(conn) == [
        ("mr-alpha-server", "cluster", "Debian GNU/Linux", "13", "6.12.0-1-amd64", "x86_64"),
        ("mr-eta-device", "storage", None, None, None, None),
        ("mr-gamma-nas", "storage", "Example NAS OS", None, "5.10.0", None),
    ]


def test_the_view_follows_the_tables(before_0007):
    conn, ids, _defs, _applied = before_0007
    eta = conn.execute("SELECT id FROM host WHERE name = 'mr-eta-device'").fetchone()[0]
    f.os_info(conn, eta, os_name="Android", os_version="14")
    conn.execute("DELETE FROM host WHERE id = %s", (ids["gamma"],))
    rows = {r[0]: r[1:] for r in _grafana_rows(conn)}
    assert set(rows) == {"mr-alpha-server", "mr-eta-device"}
    assert rows["mr-eta-device"] == ("storage", "Android", "14", None, None)


def test_only_the_os_view_is_new_for_grafana_and_no_base_table_opens(before_0007):
    conn, _ids, _defs, _applied = before_0007
    assert conn.execute("SELECT has_table_privilege('msm_grafana', 'reporting.os', 'SELECT')").fetchone()[0]
    for priv in ("INSERT", "UPDATE", "DELETE"):
        assert not conn.execute(
            "SELECT has_table_privilege('msm_grafana', 'reporting.os', %s)", (priv,)
        ).fetchone()[0]
    granted = {
        r[0]
        for r in conn.execute(
            "SELECT table_schema || '.' || table_name FROM information_schema.role_table_grants"
            " WHERE grantee = 'msm_grafana'"
        )
    }
    assert {g for g in granted if not g.startswith("reporting.")} == set()
    assert not conn.execute(
        "SELECT has_table_privilege('msm_grafana', 'public.os_info', 'SELECT')"
    ).fetchone()[0]
    # msm_app reads only reporting.gaps (metrics), not the new view
    assert not conn.execute("SELECT has_table_privilege('msm_app', 'reporting.os', 'SELECT')").fetchone()[0]


def test_0007_changes_no_existing_view(before_0007):
    conn, _ids, defs, _applied = before_0007
    assert _view_defs(conn) == defs


def test_0007_on_an_empty_0006_database(fresh_db, tmp_path):
    with _migrated_to(fresh_db, tmp_path, "0006") as conn:
        migrate.apply(conn, f.MIGRATIONS)
        assert "0007" in [r[0] for r in conn.execute("SELECT version FROM schema_migrations")]
        assert _grafana_rows(conn) == []


def _os_view_state(conn) -> tuple:
    acl = conn.execute("SELECT relacl::text FROM pg_class WHERE oid = 'reporting.os'::regclass").fetchone()
    view = conn.execute(
        "SELECT definition FROM pg_views WHERE schemaname = 'reporting' AND viewname = 'os'"
    ).fetchone()
    return acl, view


def test_a_second_run_of_0007_by_hand_changes_nothing(before_0007):
    """Like 0006: the whole file sent again (psql) neither fails nor changes the view, its grant or rows."""
    conn, _ids, _defs, _applied = before_0007
    rows = _grafana_rows(conn)
    state = _os_view_state(conn)
    sql = (f.MIGRATIONS / "0007_reporting_os.sql").read_text(encoding="utf-8")
    conn.execute(sql)
    assert _grafana_rows(conn) == rows
    assert _os_view_state(conn) == state
