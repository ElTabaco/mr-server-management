"""P2-D7: migrations/0005_survey_cpu_guard.sql - hardware.cpu_threads (logical CPUs) next to cpu_cores
(physical cores) with the data move of survey-sourced cpu_cores, and the CamelCase path-word guard rule.

The data move is tested on a database migrated to 0004 that holds BOTH survey- and notes/owner/import-sourced
cpu_cores values (the survey wrote logical CPUs into cpu_cores until P2-D7); then 0005 is applied on top.
"""

import contextlib
import shutil

import factories as f
import psycopg
import pytest
from psycopg import errors

from msm_api import migrate

SURVEY = {
    "kind": "survey",
    "ref": "survey:mr-alpha-server@2026-12-01T10:00:00Z",
    "at": "2026-12-01T10:00:00Z",
}
NOTES = {"kind": "notes", "ref": "notes:Server-Groups.md#L9", "at": "2026-10-27T00:00:00Z"}
OWNER = {"kind": "owner", "ref": "owner:2026-11-01", "at": "2026-11-01T00:00:00Z"}
IMPORT = {"kind": "import", "ref": "import:servers.yaml", "at": "2026-12-01T00:00:00Z"}


@contextlib.contextmanager
def _migrated_to(dsn, tmp_path, last: str):
    """Autocommit connection to DSN with every repo migration up to LAST applied (a tmp copy of the dir)."""
    mig = tmp_path / f"migrations-{last}"
    mig.mkdir()
    for path in sorted(f.MIGRATIONS.glob("*.sql")):
        if path.name[:4] <= last:
            shutil.copy(path, mig / path.name)
    with psycopg.connect(dsn, autocommit=True) as conn:
        migrate.apply(conn, mig)
        yield conn


def _hw(conn, name, sources, **cols):
    hid = f.host(conn, name)
    keys = [k for k, v in cols.items() if v is not None]
    src = {k: sources for k in keys}
    f.hardware(conn, hid, sources=src, **cols)
    return hid


def _row_0004(conn, hid):
    """(cpu_cores, None, cpu, sources) before 0005 (no cpu_threads column yet)."""
    cores, cpu, sources = conn.execute(
        "SELECT cpu_cores, cpu, sources FROM hardware WHERE host_id = %s", (hid,)
    ).fetchone()
    return cores, None, cpu, sources


def _row(conn, hid):
    return conn.execute(
        "SELECT cpu_cores, cpu_threads, cpu, sources FROM hardware WHERE host_id = %s", (hid,)
    ).fetchone()


@pytest.fixture
def before_0005(fresh_db, tmp_path):
    """A 0004 database with hardware rows from every source kind, then 0005 applied on top."""
    with _migrated_to(fresh_db, tmp_path, "0004") as conn:
        assert "cpu_threads" not in {
            r[0]
            for r in conn.execute(
                "SELECT column_name FROM information_schema.columns WHERE table_name = 'hardware'"
            )
        }
        ids = {
            "survey": _hw(conn, "mr-alpha-server", SURVEY, cpu="example-cpu-1", cpu_cores=16, memory_mb=4096),
            "notes": _hw(conn, "mr-beta-server", NOTES, cpu="example-cpu-2", cpu_cores=8),
            "owner": _hw(conn, "mr-gamma-nas", OWNER, cpu_cores=4),
            "import": _hw(conn, "mr-delta-device", IMPORT, cpu_cores=2),
            "none": _hw(conn, "mr-epsilon-device", SURVEY, cpu="example-cpu-3"),
        }
        before = {k: _row_0004(conn, hid) for k, hid in ids.items()}
        applied = migrate.apply(conn, f.MIGRATIONS)
        yield conn, ids, before, applied


def test_0005_is_applied_on_top_of_0004(before_0005):
    conn, _ids, _before, _applied = before_0005
    versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations ORDER BY version")]
    assert versions.index("0005") == versions.index("0004") + 1  # later migrations (0006+) may follow


def test_survey_sourced_cpu_cores_move_to_cpu_threads_with_their_source(before_0005):
    conn, ids, before, _applied = before_0005
    cores, threads, cpu, sources = _row(conn, ids["survey"])
    assert (cores, threads, cpu) == (None, 16, "example-cpu-1")
    assert sources["cpu_threads"] == SURVEY  # the original survey stamp, unchanged
    assert "cpu_cores" not in sources
    assert sources["cpu"] == SURVEY and sources["memory_mb"] == SURVEY


@pytest.mark.parametrize("kind", ["notes", "owner", "import"])
def test_notes_owner_and_import_sourced_cpu_cores_stay(before_0005, kind):
    conn, ids, before, _applied = before_0005
    cores, threads, cpu, sources = _row(conn, ids[kind])
    assert cores == before[kind][0] and threads is None and cpu == before[kind][2]
    assert sources == before[kind][3] and "cpu_threads" not in sources


def test_a_row_without_cpu_cores_is_untouched(before_0005):
    conn, ids, before, _applied = before_0005
    assert _row(conn, ids["none"]) == (None, None, "example-cpu-3", before["none"][3])


def test_cpu_threads_is_a_positive_integer_and_needs_a_source(before_0005):
    conn, ids, _before, _applied = before_0005
    with pytest.raises(errors.CheckViolation):
        conn.execute(
            "UPDATE hardware SET cpu_threads = 0, sources = sources WHERE host_id = %s", (ids["notes"],)
        )
    with pytest.raises(errors.CheckViolation, match="missing source for cpu_threads"):
        conn.execute("UPDATE hardware SET cpu_threads = 8 WHERE host_id = %s", (ids["notes"],))


def test_the_app_role_can_write_cpu_threads(before_0005):
    conn, ids, _before, _applied = before_0005
    assert conn.execute(
        "SELECT has_column_privilege('msm_app', 'public.hardware', 'cpu_threads', 'UPDATE'),"
        " has_function_privilege('msm_app', 'public.msm_secret_path_segment_ok(text)', 'EXECUTE'),"
        " has_function_privilege('public', 'public.msm_secret_path_segment_ok(text)', 'EXECUTE')"
    ).fetchone() == (True, True, False)


def test_reporting_gaps_see_cpu_threads(before_0005):
    """reporting.gaps reads to_jsonb(hardware): a hardware.cpu_threads required fact is answered by 0005's
    column (no view change needed)."""
    conn, ids, _before, _applied = before_0005
    conn.execute("UPDATE entity_type SET required_facts = '{hardware.cpu_threads}' WHERE name = 'server'")
    missing = {
        r[0] for r in conn.execute("SELECT host FROM reporting.gaps WHERE fact = 'hardware.cpu_threads'")
    }
    assert "mr-alpha-server" not in missing and "mr-beta-server" in missing


def test_0005_on_an_empty_0004_database(fresh_db, tmp_path):
    with _migrated_to(fresh_db, tmp_path, "0004") as conn:
        migrate.apply(conn, f.MIGRATIONS)
        assert conn.execute("SELECT count(*) FROM hardware").fetchone()[0] == 0
        versions = [r[0] for r in conn.execute("SELECT version FROM schema_migrations")]
        assert "0005" in versions


def test_r10_a_second_run_of_0005_by_hand_moves_no_physical_cores(before_0005):
    """P2-D7 R10: 0005 is applied once by msm_api.migrate; run again by hand (psql, no ON_ERROR_STOP) after a
    new survey wrote PHYSICAL cores, the file must neither fail half-way nor move them into cpu_threads."""
    conn, ids, _before, _applied = before_0005
    conn.execute(
        "UPDATE hardware SET cpu_cores = 8, sources = sources || jsonb_build_object('cpu_cores', %s::jsonb)"
        " WHERE host_id = %s",
        (psycopg.types.json.Jsonb(SURVEY), ids["survey"]),
    )
    sql = (f.MIGRATIONS / "0005_survey_cpu_guard.sql").read_text(encoding="utf-8")
    conn.execute(sql)  # the whole file again, as psql would send it
    cores, threads, _cpu, sources = _row(conn, ids["survey"])
    assert (cores, threads) == (8, 16) and sources["cpu_cores"] == SURVEY
