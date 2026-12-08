"""T14C: DELETE /v1/hosts/{name}[?force=true] (plan 1.6 Delete, A3, D11) - mentions -> 409 without force;
with force ONE transaction: cascade, lane strip, exception delete when empty, other hosts' artifact names
cleaned, service.endpoint_url NULL, free text -> "[former-server]", orphan audit rows deleted. msm_app."""

import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, RW, bearer, make_client

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
DELTA = ("mr-delta-server", "mr-delta", "delta-server")


@pytest.fixture
def env(fresh_db):
    """Seeded inventory plus records of OTHER owners that name mr-delta-server."""
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        f.service(admin, "example-api", endpoint_url="http://delta-server:8080/api")
        admin.execute(
            "UPDATE host_group SET usage_rule = 'batch jobs go to mr-delta-server; backup target 192.0.2.21'"
            " WHERE name = 'lab'"
        )
        gamma = admin.execute("SELECT id FROM host WHERE name = 'mr-gamma-nas'").fetchone()[0]
        admin.execute(
            "UPDATE artifact_entry SET names = names || '{mr-delta}'"
            " WHERE host_id = %s AND artifact = 'ssh_config'",
            (gamma,),
        )
        admin.execute(
            'UPDATE vault_row SET cells = cells || \'{"Notes": "uses mr-delta as jump"}\' WHERE host_id = %s',
            (gamma,),
        )
        admin.execute(
            "UPDATE host_group SET ssh_comment = ssh_comment || '{\"# via delta-server\"}' WHERE name = 'lab'"
        )
        admin.execute(
            "INSERT INTO lock_audit (ts_text, action, host_id, host_text, source, natural_key)"
            " VALUES ('2026-01-01T00:00:00Z', 'relock', NULL, 'mr-delta-server', 'local', %s)",
            ("f" * 64 + ":1",),
        )
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def _delete(client, name, force=False, token=RW):
    return client.delete(f"/v1/hosts/{name}" + ("?force=true" if force else ""), headers=bearer(token))


def _export(client) -> dict:
    return client.get("/v1/export", headers=bearer(RO)).json()


def _mentions(client, term):
    return client.get("/v1/mentions", params={"term": term}, headers=bearer(RW)).json()


def test_delete_with_mentions_is_409_with_the_list_and_changes_nothing(env):
    client, _ = env
    before = _export(client)
    r = _delete(client, "mr-delta-server")
    assert r.status_code == 409 and r.json()["error"] == "mentions"
    rows = r.json()["mentions"]
    assert rows and not any(x["own"] for x in rows)
    tables = {x["table"] for x in rows}
    assert {"lock_exception", "lock_exception_lane", "host_group", "service", "artifact_entry"} <= tables
    assert _export(client) == before


def test_a_host_without_mentions_is_deleted_without_force(env):
    client, admin = env
    body = {"name": "mr-omega-server", "group": "lab", "access": [{"protocol": "ssh", "port": 22}]}
    assert client.post("/v1/hosts", json=body, headers=bearer(RW)).status_code == 201
    r = _delete(client, "mr-omega-server")
    assert r.status_code == 200, r.text
    assert r.json()["counts"]["host"] == 1 and r.json()["counts"]["artifact_entry"] == 3
    assert admin.execute("SELECT count(*) FROM host WHERE name = 'mr-omega-server'").fetchone()[0] == 0
    n = admin.execute("SELECT count(*) FROM lock_audit WHERE host_text = 'mr-omega-server'").fetchone()[0]
    assert n == 0 and r.json()["audit_rows_purged"] == 1


def test_force_delete_of_delta_strips_lanes_rewrites_free_text_and_leaves_no_mention(env):
    client, admin = env
    general_before = next(e for e in _export(client)["lock_exceptions"] if e["id"] == "example-general")
    r = _delete(client, "mr-delta-server", force=True)
    assert r.status_code == 200, r.text
    body = r.json()
    doc = _export(client)
    assert "mr-delta-server" not in [h["name"] for h in doc["hosts"]]
    exc = {e["id"]: e for e in doc["lock_exceptions"]}
    assert [ln["lane"] for ln in exc["example-review"]["lanes"]] == ["preferred"]
    assert not [k for k in exc["example-review"]["fields"] if k.startswith("fallback")]
    assert not [k for k in exc["example-review"]["field_order"] if k.startswith("fallback")]
    assert "example-inference" not in exc and exc["example-general"] == general_before
    assert body["deleted_exceptions"] == ["example-inference"]
    assert {(s["exception"], s["lane"]) for s in body["stripped_lanes"]} == {
        ("example-review", "fallback"),
        ("example-inference", "main"),
    }
    lab = next(g for g in doc["groups"] if g["name"] == "lab")
    assert lab["usage_rule"] == "batch jobs go to [former-server]; backup target 192.0.2.21"
    assert lab["ssh_comment"][-1] == "# via [former-server]"  # text[]
    gamma_cells = next(h for h in doc["hosts"] if h["name"] == "mr-gamma-nas")["vault_row"]["cells"]
    assert gamma_cells["Notes"] == "uses [former-server] as jump"  # jsonb
    assert any(x["term"] == "192.0.2.21" and x["table"] == "host_group" for x in body["ip_mentions"])
    gamma = next(h for h in doc["hosts"] if h["name"] == "mr-gamma-nas")
    assert "mr-delta" not in gamma["artifacts"]["ssh_config"]["names"]
    svc = {s["name"]: s for s in doc["services"]}
    assert svc["example-api"]["endpoint_url"] is None and "endpoint_url" not in svc["example-api"]["sources"]
    assert (
        admin.execute("SELECT count(*) FROM lock_audit WHERE host_text = 'mr-delta-server'").fetchone()[0]
        == 0
    )
    assert body["audit_rows_purged"] >= 1
    for term in DELTA:
        assert _mentions(client, term) == [], term


def test_force_delete_counts_per_table(env):
    client, _ = env
    body = _delete(client, "mr-delta-server", force=True).json()
    assert body["counts"]["host"] == 1 and body["counts"]["host_alias"] == 2
    assert body["counts"]["lock_exception_lane"] == 2
    assert body["artifact_names_removed"] == 1 and body["services_cleared"] == ["example-api"]


def test_unknown_host_is_404_and_ro_is_403(env):
    client, _ = env
    assert _delete(client, "mr-omega-nas").status_code == 404
    assert _delete(client, "mr-delta-server", force=True, token=RO).status_code == 403
