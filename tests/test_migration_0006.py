"""P2-D8: migrations/0006_disks_sizes.sql - the physical-disk table, the required-facts grammar
(`disk>=N`, `storage.<k>`), the server/nas profile, reporting.gaps for the new entries and the new reporting
views (hardware, disks, storage) with their grants.

Tested on a database migrated to 0005 that holds data (hosts with hardware, sized and sizeless volumes, an
owner-edited and an owner-added entity type), then 0006 applied on top; and once more by hand (re-runnable).
"""

import contextlib
import shutil

import factories as f
import psycopg
import pytest
from psycopg import errors
from psycopg.types.json import Jsonb
from test_secret_guard import build

from msm_api import migrate

SURVEY = {
    "kind": "survey",
    "ref": "survey:mr-alpha-server@2026-12-01T10:00:00Z",
    "at": "2026-12-01T10:00:00Z",
}
NOTES = {
    "kind": "notes",
    "ref": "vault:Projects/Server-Groups.md#mr-gamma-nas:L9",
    "at": "2026-12-01T00:00:00Z",
}
NEW_FACTS = ("disk>=1", "storage.size_bytes")
DISK_COLS = ("name", "model", "size_bytes", "kind", "transport", "rotational")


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


def _disk(conn, hid, ord_=0, sources=None, **cols):
    keys = [k for k, v in cols.items() if v is not None]
    src = {k: (sources or SURVEY) for k in keys}
    names = ", ".join(["host_id", "ord", *cols, "sources"])
    marks = ", ".join(["%s"] * (len(cols) + 3))
    return conn.execute(
        f"INSERT INTO disk ({names}) VALUES ({marks}) RETURNING id",  # noqa: S608 - fixed test columns
        (hid, ord_, *cols.values(), Jsonb(src)),
    ).fetchone()[0]


def _types(conn) -> dict:
    return dict(conn.execute("SELECT name, required_facts FROM entity_type"))


@pytest.fixture
def before_0006(fresh_db, tmp_path):
    """A 0005 database with data, then 0006 applied on top."""
    with _migrated_to(fresh_db, tmp_path, "0005") as conn:
        assert conn.execute("SELECT to_regclass('public.disk')").fetchone()[0] is None
        alpha = f.host(conn, "mr-alpha-server")
        f.hardware(conn, alpha, cpu="example-cpu-1", memory_mb=14745)
        f.storage(conn, alpha, mount="/", fs="ext4", size_bytes=500_000_000_000)
        gamma = f.host(conn, "mr-gamma-nas", entity_type="nas")
        f.storage(conn, gamma, mount="/srv/export/example", fs="ext4")  # no size
        f.host(conn, "mr-eta-device", entity_type="device")
        # the owner edited the server profile and added a type of their own
        conn.execute(
            "UPDATE entity_type SET required_facts = required_facts || '{os.os_version}'"
            " WHERE name = 'server'"
        )
        conn.execute(
            "INSERT INTO entity_type (name, applies_to, required_facts)"
            " VALUES ('appliance', 'host', '{os.kernel}')"
        )
        before = _types(conn)
        applied = migrate.apply(conn, f.MIGRATIONS)
        yield conn, {"alpha": alpha, "gamma": gamma}, before, applied


def test_0006_is_applied_on_top_of_0005(before_0006):
    conn, _ids, _before, _applied = before_0006
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert versions.index("0006") == versions.index("0005") + 1  # later migrations (0007+) may follow


def test_the_disk_table_has_the_fact_columns(before_0006):
    conn, _ids, _before, _applied = before_0006
    cols = {
        r[0]: r[1]
        for r in conn.execute(
            "SELECT column_name, data_type FROM information_schema.columns WHERE table_name = 'disk'"
        )
    }
    assert {c: cols[c] for c in DISK_COLS} == {
        "name": "text",
        "model": "text",
        "size_bytes": "bigint",
        "kind": "text",
        "transport": "text",
        "rotational": "boolean",
    }
    assert {"id", "host_id", "ord", "attributes", "sources", "created_at", "updated_at"} <= set(cols)


def test_a_disk_row_needs_a_source_for_every_fact(before_0006):
    conn, ids, _before, _applied = before_0006
    with pytest.raises(errors.CheckViolation, match="missing source for size_bytes"):
        conn.execute("INSERT INTO disk (host_id, size_bytes, sources) VALUES (%s, 5, '{}')", (ids["alpha"],))
    did = _disk(conn, ids["alpha"], name="sda", size_bytes=500_107_862_016, kind="ssd", rotational=False)
    with pytest.raises(errors.CheckViolation, match="stale source for size_bytes"):
        conn.execute("UPDATE disk SET size_bytes = 6 WHERE id = %s", (did,))
    # id, host_id and ord are no facts
    conn.execute("UPDATE disk SET ord = 3 WHERE id = %s", (did,))


@pytest.mark.parametrize(
    ("col", "value"),
    [("size_bytes", 0), ("size_bytes", -1), ("kind", "floppy"), ("kind", "SSD"), ("name", "a\nb")],
)
def test_disk_checks_refuse_bad_values(before_0006, col, value):
    conn, ids, _before, _applied = before_0006
    with pytest.raises(errors.CheckViolation):
        _disk(conn, ids["alpha"], **{col: value})


@pytest.mark.parametrize("kind", ["ssd", "hdd", "nvme", "sd", "emmc", "usb", "unknown"])
def test_every_disk_kind_is_accepted(before_0006, kind):
    conn, ids, _before, _applied = before_0006
    _disk(conn, ids["alpha"], kind=kind)


def test_a_device_name_is_unique_per_host_but_notes_rows_may_have_none(before_0006):
    conn, ids, _before, _applied = before_0006
    _disk(conn, ids["alpha"], name="sda")
    _disk(conn, ids["gamma"], name="sda")
    _disk(conn, ids["alpha"], ord_=1, sources=NOTES, size_bytes=4_000_000_000_000)
    _disk(conn, ids["alpha"], ord_=2, sources=NOTES, size_bytes=4_000_000_000_000)
    with pytest.raises(errors.UniqueViolation):
        _disk(conn, ids["alpha"], name="sda")


def test_secret_shaped_disk_values_are_refused(before_0006):
    conn, ids, _before, _applied = before_0006
    with pytest.raises(errors.CheckViolation, match="secret-shaped value refused"):
        _disk(conn, ids["alpha"], model=build({"gen": "alnum", "n": 40}))


def test_updated_at_is_touched_and_rows_go_with_the_host(before_0006):
    conn, ids, _before, _applied = before_0006
    did = _disk(conn, ids["alpha"], name="sda")
    before = conn.execute("SELECT updated_at FROM disk WHERE id = %s", (did,)).fetchone()[0]
    with conn.transaction():
        conn.execute("UPDATE disk SET ord = 1 WHERE id = %s", (did,))
    assert conn.execute("SELECT updated_at FROM disk WHERE id = %s", (did,)).fetchone()[0] > before
    conn.execute("DELETE FROM host WHERE id = %s", (ids["alpha"],))
    assert conn.execute("SELECT count(*) FROM disk").fetchone()[0] == 0


def test_the_required_facts_grammar_takes_disk_and_storage_columns(before_0006):
    conn, _ids, _before, _applied = before_0006
    ok = "'{disk>=1,disk>=12,storage.size_bytes,storage.fs,storage>=2}'"
    conn.execute(f"INSERT INTO entity_type (name, applies_to, required_facts) VALUES ('x', 'host', {ok})")  # noqa: S608
    for bad in ("disk.size_bytes", "disk>=", "disk>=1000", "storage.Size", "disks>=1", "storage..x"):
        with pytest.raises(errors.CheckViolation):
            conn.execute(
                "INSERT INTO entity_type (name, applies_to, required_facts) VALUES ('y', 'host', %s)",
                ([bad],),
            )


def test_server_and_nas_require_a_disk_and_sized_volumes_and_owner_edits_stay(before_0006):
    conn, _ids, before, _applied = before_0006
    now = _types(conn)
    for name in ("server", "nas"):
        assert now[name] == before[name] + list(NEW_FACTS)
        assert "hardware.memory_mb" in now[name]
    assert "os.os_version" in now["server"]  # the owner's edit
    for name in ("device", "adb-device", "appliance", "k8s-app"):
        assert now[name] == before[name]


def test_gaps_report_a_missing_disk_and_a_sizeless_volume(before_0006):
    conn, ids, _before, _applied = before_0006

    def gaps(host):
        return {
            r[0]
            for r in conn.execute("SELECT fact FROM reporting.gaps WHERE host = %s", (host,))
            if r[0] in NEW_FACTS
        }

    assert gaps("mr-alpha-server") == {"disk>=1"}
    assert gaps("mr-gamma-nas") == {"disk>=1", "storage.size_bytes"}
    assert gaps("mr-eta-device") == set()  # not in the device profile
    _disk(conn, ids["alpha"], name="nvme0n1", kind="nvme")
    assert gaps("mr-alpha-server") == set()
    _disk(conn, ids["gamma"], sources=NOTES, size_bytes=4_000_000_000_000)
    conn.execute(
        "UPDATE storage_volume SET size_bytes = 2199023255552,"
        " sources = sources || jsonb_build_object('size_bytes', %s::jsonb) WHERE host_id = %s",
        (Jsonb(NOTES), ids["gamma"]),
    )
    assert gaps("mr-gamma-nas") == set()


def test_storage_column_fact_is_answered_by_an_attribute_too(before_0006):
    conn, ids, _before, _applied = before_0006
    conn.execute("UPDATE entity_type SET required_facts = '{storage.tier}' WHERE name = 'nas'")
    assert conn.execute("SELECT count(*) FROM reporting.gaps WHERE host = 'mr-gamma-nas'").fetchone()[0] == 1
    conn.execute(
        'UPDATE storage_volume SET attributes = \'{"tier": "cold"}\','
        " sources = sources || jsonb_build_object('attributes.tier', %s::jsonb) WHERE host_id = %s",
        (Jsonb(NOTES), ids["gamma"]),
    )
    assert conn.execute("SELECT count(*) FROM reporting.gaps WHERE host = 'mr-gamma-nas'").fetchone()[0] == 0


def test_the_new_reporting_views_exist_and_only_they_are_new_for_grafana(before_0006, fresh_db, tmp_path):
    conn, _ids, _before, _applied = before_0006
    views = {r[0] for r in conn.execute("SELECT viewname FROM pg_views WHERE schemaname = 'reporting'")}
    assert {"hardware", "disks", "storage"} <= views
    for view in ("hardware", "disks", "storage"):
        assert conn.execute(
            "SELECT has_table_privilege('msm_grafana', %s, 'SELECT')", (f"reporting.{view}",)
        ).fetchone()[0]
    granted = {
        r[0]
        for r in conn.execute(
            "SELECT table_schema || '.' || table_name FROM information_schema.role_table_grants"
            " WHERE grantee = 'msm_grafana'"
        )
    }
    assert {g for g in granted if not g.startswith("reporting.")} == set()
    assert not conn.execute("SELECT has_table_privilege('msm_grafana', 'public.disk', 'SELECT')").fetchone()[
        0
    ]
    assert conn.execute(
        "SELECT has_table_privilege('msm_app', 'public.disk', 'INSERT'),"
        " has_table_privilege('msm_app', 'public.disk', 'DELETE')"
    ).fetchone() == (True, True)


def test_the_grafana_role_reads_the_views(before_0006):
    conn, ids, _before, _applied = before_0006
    _disk(conn, ids["alpha"], name="nvme0n1", size_bytes=512_110_190_592, kind="nvme", transport="nvme")
    conn.execute("SET ROLE msm_grafana")
    try:
        hw = {r[0]: r[1:] for r in conn.execute("SELECT host, memory_mb, ram, disks FROM reporting.hardware")}
        disks = conn.execute("SELECT host, name, size_bytes, kind, source FROM reporting.disks").fetchall()
        storage = conn.execute("SELECT host, mount, size_bytes, source FROM reporting.storage").fetchall()
    finally:
        conn.execute("RESET ROLE")
    assert hw["mr-alpha-server"] == (14745, "14.4 GiB", "512 GB")
    assert hw["mr-gamma-nas"] == (None, None, None)
    assert disks == [("mr-alpha-server", "nvme0n1", 512_110_190_592, "nvme", "survey")]
    assert sorted(storage, key=str) == sorted(
        [
            ("mr-alpha-server", "/", 500_000_000_000, "import"),
            # source = the kind of the size's source, else of the row's other values
            ("mr-gamma-nas", "/srv/export/example", None, "import"),
        ],
        key=str,
    )


def test_0006_on_an_empty_0005_database(fresh_db, tmp_path):
    with _migrated_to(fresh_db, tmp_path, "0005") as conn:
        migrate.apply(conn, f.MIGRATIONS)
        assert conn.execute("SELECT count(*) FROM disk").fetchone()[0] == 0
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
        assert versions.index("0006") == versions.index("0005") + 1


def test_a_second_run_of_0006_by_hand_changes_nothing(before_0006):
    """Like 0005 R10: the whole file sent again (psql) neither fails nor duplicates profile entries,
    triggers or rows; the data written in between stays."""
    conn, ids, _before, _applied = before_0006
    did = _disk(conn, ids["alpha"], name="sda", size_bytes=500_107_862_016, kind="ssd")
    types = _types(conn)
    triggers = conn.execute(
        "SELECT tgname FROM pg_trigger WHERE tgrelid = 'public.disk'::regclass AND NOT tgisinternal"
        " ORDER BY 1"
    ).fetchall()
    sql = (f.MIGRATIONS / "0006_disks_sizes.sql").read_text(encoding="utf-8")
    conn.execute(sql)
    assert _types(conn) == types
    assert (
        conn.execute(
            "SELECT tgname FROM pg_trigger WHERE tgrelid = 'public.disk'::regclass AND NOT tgisinternal"
            " ORDER BY 1"
        ).fetchall()
        == triggers
    )
    assert [r[0] for r in triggers] == ["msm_reject_secrets", "msm_require_sources", "msm_touch"]
    assert conn.execute("SELECT id, size_bytes FROM disk").fetchall() == [(did, 500_107_862_016)]


def test_0006_adds_no_constraint_existing_rows_violate(before_0006):
    """c2-a5: the 0005 rows (a sizeless volume among them) are untouched by 0006."""
    conn, ids, _before, _applied = before_0006
    rows = conn.execute("SELECT host_id, mount, size_bytes FROM storage_volume ORDER BY host_id").fetchall()
    assert rows == [(ids["alpha"], "/", 500_000_000_000), (ids["gamma"], "/srv/export/example", None)]
    assert conn.execute("SELECT memory_mb FROM hardware WHERE host_id = %s", (ids["alpha"],)).fetchone() == (
        14745,
    )
