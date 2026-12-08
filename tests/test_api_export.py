"""T11: GET /v1/export (snapshot_io.export) of a database seeded directly by SQL (tests/dbseed.py)."""

import copy
import json
from pathlib import Path

import dbseed
import factories as f
import psycopg
import pytest
from psycopg.types.json import Jsonb
from test_api_core import RO, RW, bearer, make_client

from msm_api import snapshot_io
from msm_inventory import snapshot

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))


def seeded_catalogue(conn) -> list[dict]:
    rows = conn.execute(
        "SELECT name, applies_to, description, required_facts, attributes FROM entity_type ORDER BY name"
    ).fetchall()
    return [
        dict(zip(("name", "applies_to", "description", "required_facts", "attributes"), r, strict=True))
        for r in rows
    ]


def expected_with_catalogue(conn, doc: dict = EXPECTED) -> dict:
    """The import snapshot carries `entity_types: []` (no source file has the catalogue, T24B-FFIX-1); the
    database always holds the migration seed, so an export lists it."""
    return snapshot.normalize(doc | {"entity_types": seeded_catalogue(conn)})


@pytest.fixture
def seeded(fresh_db):
    with f.migrated(fresh_db) as conn:
        dbseed.seed(conn, EXPECTED)
        yield fresh_db, conn


@pytest.mark.parametrize("token", [RO, RW], ids=["ro", "rw"])
def test_export_of_the_seeded_expected_snapshot_equals_it(seeded, token):
    dsn, conn = seeded
    client = make_client(dsn)
    try:
        r = client.get("/v1/export", headers=bearer(token))
    finally:
        client.app.state.db.close()
    assert r.status_code == 200
    got = snapshot.normalize(r.json())
    want = expected_with_catalogue(conn)
    assert {n for n in ("llm-endpoint", "server", "k8s-app")} <= {e["name"] for e in got["entity_types"]}
    for key in want:
        assert got[key] == want[key], key
    assert got == want
    assert snapshot.validate(got) == []


def test_export_needs_a_token(seeded):
    dsn, _ = seeded
    client = make_client(dsn)
    try:
        assert client.get("/v1/export").status_code == 401
    finally:
        client.app.state.db.close()


def test_export_function_is_deterministic(seeded):
    _, conn = seeded
    one, two = snapshot_io.export(conn), snapshot_io.export(conn)
    assert json.dumps(one, sort_keys=True) == json.dumps(two, sort_keys=True)
    assert snapshot.normalize(one) == one


def test_lock_seq_is_null_for_imported_states_and_the_journal_position_after_a_change(seeded):
    _, conn = seeded
    hid = conn.execute("SELECT id FROM host WHERE name = 'mr-gamma-nas'").fetchone()[0]
    line = {
        "ts": "2026-02-01T00:00:00Z",
        "action": "unlock",
        "host": "mr-gamma-nas",
        "by": "owner",
        "task": "t1",
    }
    conn.execute(
        "SELECT * FROM msm_lock_change(%s, 'UNLOCKED', 't1', 'owner', '2026-02-01T00:00:00Z', %s)",
        (
            hid,
            Jsonb(
                {
                    "ts_text": line["ts"],
                    "action": "unlock",
                    "host_text": "mr-gamma-nas",
                    "by_user": "owner",
                    "task": "t1",
                    "key_order": list(line),
                    "source": "api",
                    "natural_key": "b" * 64 + ":1",
                }
            ),
        ),
    )
    doc = snapshot_io.export(conn)
    hosts = {h["name"]: h for h in doc["hosts"]}
    n = len(EXPECTED["lock_audit"]) + 1
    assert hosts["mr-gamma-nas"]["lock"]["state"] == "UNLOCKED"
    assert hosts["mr-gamma-nas"]["lock"]["lock_seq"] == n
    assert hosts["mr-alpha-server"]["lock"]["lock_seq"] is None  # imported state
    assert doc["lock_audit"][-1] == {
        "seq": n,
        "line": line,
        "key_order": list(line),
        "source": "api",
        "natural_key": "b" * 64 + ":1",
    }


def test_dbseed_round_trips_an_exported_snapshot_with_lock_seq(seeded, pg_server):
    """dbseed maps a non-null lock_seq (journal position) back to the inserted audit row."""
    _, conn = seeded
    first = snapshot_io.export(conn)
    doc = copy.deepcopy(first)
    dsn2 = pg_server.create_db()
    try:
        with f.migrated(dsn2) as conn2:
            dbseed.seed(conn2, doc)
            assert snapshot_io.export(conn2) == first
    finally:
        pg_server.drop_db(dsn2)


def test_a_service_on_a_host_needs_no_source_for_the_host_link(fresh_db):
    """service.host_id is the row's link like host_id in every fact table (needed to import services)."""
    with f.migrated(fresh_db) as conn:
        hid = f.host(conn, "mr-alpha-server")
        conn.execute(
            "INSERT INTO service (name, kind, host_id, port, sources)"
            " VALUES ('x-api', 'http-endpoint', %s, 80, %s)",
            (hid, Jsonb({"port": f.source()})),
        )
        with pytest.raises(psycopg.errors.CheckViolation, match="orphan source for host_id"):
            conn.execute(
                "INSERT INTO service (name, kind, host_id, sources)"
                " VALUES ('y-api', 'http-endpoint', %s, %s)",
                (hid, Jsonb({"host_id": f.source()})),
            )
