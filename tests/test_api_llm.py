"""T17: LLM endpoints (plan 1.6 LLM record contract, A1, e8, c2-a1) - GET /v1/llm-registry {document,
revisions}, GET/PUT /v1/llm/{record_name} (ETag / If-Match), POST /v1/llm {record_name, host, record}.
Records are the tagged wire form (yamltags); split/rebuild only through msm_inventory.llm_record.
Clearing lock.workload_lock or changing lock.authorized_workload needs a non-blank authorization (event row
with the verbatim text). The API runs as msm_app."""

import copy
import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from psycopg.types.json import Jsonb
from test_api_core import RO, RW, bearer, make_client

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
RECORDS = {h["llm"]["record_name"]: h["llm"] for h in DATASET["hosts"] if h.get("llm")}
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
AUTH = "Owner: Workload-Freigabe ok ✓ (2026-12-08)"


def _seeded(fresh_db, snapshot):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, snapshot)
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


@pytest.fixture
def env(fresh_db):
    yield from _seeded(fresh_db, EXPECTED)


@pytest.fixture
def no_delta(fresh_db):
    """The seed without the delta-server record (and its history events)."""
    snap = copy.deepcopy(EXPECTED)
    delta = next(h for h in snap["hosts"] if h["name"] == "mr-delta-server")
    delta["llm"], delta["events"] = None, []
    yield from _seeded(fresh_db, snap)


def _get(client, record_name, token=RO):
    return client.get(f"/v1/llm/{record_name}", headers=bearer(token))


def _put(client, record_name, body, etag, token=RW):
    headers = bearer(token) | ({"If-Match": etag} if etag is not None else {})
    return client.put(f"/v1/llm/{record_name}", json=body, headers=headers)


def _record(name="mr-beta-server"):
    return copy.deepcopy(RECORDS[name]["record"])


# ---------------------------------------------------------------- read


def test_get_record_equals_the_dataset_record_incl_tags(env):
    client, _ = env
    for name, entry in RECORDS.items():
        r = _get(client, name)
        assert r.status_code == 200
        assert r.json() == entry["record"]
        assert r.headers["etag"] == '"1"'
    assert _get(client, "mr-beta-server").json()["last_verified"] == {"$yaml": "date", "v": "2026-01-15"}
    r = _get(client, "mr-omega-server")
    assert r.status_code == 404 and r.json() == {"error": "record-not-found"}


def test_registry_document_equals_the_dataset_document(env):
    client, _ = env
    r = client.get("/v1/llm-registry", headers=bearer(RO))
    assert r.status_code == 200
    ordered = sorted(RECORDS.values(), key=lambda x: x["sort_order"])
    assert r.json()["document"] == {"servers": {x["record_name"]: x["record"] for x in ordered}}
    assert list(r.json()["document"]["servers"]) == ["mr-beta-server", "delta-server"]
    assert r.json()["revisions"] == {"mr-beta-server": 1, "delta-server": 1}


def test_hardware_table_edit_appears_via_ref(env):
    client, admin = env
    hid = admin.execute("SELECT id FROM host WHERE name = 'mr-beta-server'").fetchone()[0]
    sources = f.restamp(admin, "hardware", hid, ["memory_mb"], kind="survey", ref="survey:example")
    admin.execute(
        "UPDATE hardware SET memory_mb = 131072, sources = %s WHERE host_id = %s",
        (Jsonb(sources), hid),
    )
    assert _get(client, "mr-beta-server").json()["hardware"]["memory_mb"] == 131072


# ---------------------------------------------------------------- PUT


def test_put_needs_a_current_if_match(env):
    client, _ = env
    rec = _record()
    rec["state"] = "maintenance"
    r = _put(client, "mr-beta-server", {"record": rec}, None)
    assert r.status_code == 428
    r = _put(client, "mr-beta-server", {"record": rec}, '"7"')
    assert r.status_code == 409 and r.json()["error"] == "revision-mismatch"
    r = _put(client, "mr-beta-server", {"record": rec}, '"1"')
    assert r.status_code == 200, r.text
    assert r.headers["etag"] == '"2"' and r.json()["state"] == "maintenance"
    assert _put(client, "mr-beta-server", {"record": rec}, '"1"').status_code == 409  # stale now
    assert _get(client, "mr-beta-server").json() == rec
    assert _put(client, "mr-omega-server", {"record": rec}, '"1"').status_code == 404
    assert _put(client, "mr-beta-server", {"record": rec}, '"2"', token=RO).status_code == 403


def test_put_round_trips_history_columns_and_tags(env):
    client, admin = env
    rec = _record()
    rec["model"]["context"] = 65536
    rec["history"]["failures"] = [{"at": "2026-12-01T00:00:00Z", "action": "oom", "detail": "example"}]
    rec["last_verified"] = {"$yaml": "date", "v": "2026-12-08"}
    rec["hardware"]["gpu"] = "example-gpu-2"
    r = _put(client, "mr-beta-server", {"record": rec}, '"1"')
    assert r.status_code == 200, r.text
    assert _get(client, "mr-beta-server").json() == rec
    row = admin.execute(
        "SELECT l.context_length, hw.gpu, hw.sources->'gpu'->>'kind' FROM llm_server l"
        " JOIN hardware hw ON hw.host_id = l.host_id WHERE l.record_name = 'mr-beta-server'"
    ).fetchone()
    assert row == (65536, "example-gpu-2", "api")
    events = admin.execute(
        "SELECT ord, action FROM event e JOIN host h ON h.id = e.host_id"
        " WHERE h.name = 'mr-beta-server' AND e.kind = 'llm-history' ORDER BY ord"
    ).fetchall()
    assert events == [(0, "deploy"), (1, "tune"), (2, "oom")]


@pytest.mark.parametrize(
    "record",
    [
        "not-a-record",
        {"state": {"$yaml": "bogus", "v": "x"}},
        {"state": {"$ref": "llm_server.state"}},
        {"objective": "a\nb"},
        {"objective": "ghp_" + "Ab1" * 12},
    ],
)
def test_put_refuses_bad_records(env, record):
    client, admin = env
    r = _put(client, "mr-beta-server", {"record": record}, '"1"')
    assert r.status_code == 422
    assert "ghp_" not in r.text
    assert (
        admin.execute("SELECT revision FROM llm_server WHERE record_name = 'mr-beta-server'").fetchone()[0]
        == 1
    )


def test_clear_workload_lock_and_change_authorized_workload_need_authorization(env):
    client, admin = env
    rec = _record()
    rec["lock"]["workload_lock"] = "benchmark"  # setting a lock needs no authorization
    assert _put(client, "mr-beta-server", {"record": rec}, '"1"').status_code == 200
    cleared = copy.deepcopy(rec)
    cleared["lock"]["workload_lock"] = None
    r = _put(client, "mr-beta-server", {"record": cleared}, '"2"')
    assert r.status_code == 422 and r.json()["error"] == "authorization-required"
    r = _put(client, "mr-beta-server", {"record": cleared, "authorization": "  "}, '"2"')
    assert r.status_code == 422
    changed = copy.deepcopy(rec)
    changed["lock"]["authorized_workload"] = "benchmark"
    assert _put(client, "mr-beta-server", {"record": changed}, '"2"').status_code == 422
    r = _put(client, "mr-beta-server", {"record": cleared, "authorization": AUTH}, '"2"')
    assert r.status_code == 200, r.text
    assert r.json()["lock"]["workload_lock"] is None
    rows = admin.execute(
        "SELECT h.name, e.kind, e.action, e.detail FROM event e JOIN host h ON h.id = e.host_id"
        " WHERE e.kind = 'llm-authorization' ORDER BY e.id"
    ).fetchall()
    assert rows == [
        (
            "mr-beta-server",
            "llm-authorization",
            "workload-lock-clear",
            {"record_name": "mr-beta-server", "field": "lock.workload_lock", "authorization": AUTH},
        )
    ]
    assert _get(client, "mr-beta-server").json() == cleared  # the authorization event is not history


# ---------------------------------------------------------------- POST


def test_post_creates_a_record_for_a_host_named_by_alias(no_delta):
    client, admin = no_delta
    assert _get(client, "delta-server").status_code == 404
    body = {"record_name": "delta-server", "host": "delta-server", "record": _record("delta-server")}
    r = client.post("/v1/llm", json=body, headers=bearer(RW))
    assert r.status_code == 201, r.text
    assert r.headers["etag"] == '"1"' and r.json() == body["record"]
    assert _get(client, "delta-server").json() == body["record"]
    owner = admin.execute(
        "SELECT h.name, l.sort_order FROM llm_server l JOIN host h ON h.id = l.host_id"
        " WHERE l.record_name = 'delta-server'"
    ).fetchone()
    assert owner == ("mr-delta-server", 20)
    document = client.get("/v1/llm-registry", headers=bearer(RO)).json()["document"]
    assert list(document["servers"]) == ["mr-beta-server", "delta-server"]
    r = client.post("/v1/llm", json=body, headers=bearer(RW))
    assert r.status_code == 409 and r.json()["error"] == "exists"
    other = {**body, "record_name": "mr-omega-llm", "host": "mr-omega-box"}
    r = client.post("/v1/llm", json=other, headers=bearer(RW))
    assert r.status_code == 404 and r.json() == {"error": "host-missing"}
    second = {**body, "record_name": "mr-delta-two"}
    assert client.post("/v1/llm", json=second, headers=bearer(RW)).status_code == 409  # one record per host
    bad = {**body, "record_name": "[former-server]", "host": "mr-gamma-nas"}
    assert client.post("/v1/llm", json=bad, headers=bearer(RW)).status_code == 422
    assert client.post("/v1/llm", json=body, headers=bearer(RO)).status_code == 403
