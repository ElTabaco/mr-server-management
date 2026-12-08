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


# ---------------------------------------------------------------- B8 rework (T14C:d1-d4, t1; decision B8-D1)

KAPPA = ("mr-kappa-box", "mr-kappa", "kappa-server")


def _audit(admin, host_id, host_text, n, task=None):
    admin.execute(
        "INSERT INTO lock_audit (ts_text, action, host_id, host_text, task, source, natural_key)"
        " VALUES ('2026-01-02T00:00:00Z', 'relock', %s, %s, %s, 'local', %s)",
        (host_id, host_text, task, f"{n:064x}:1"),
    )


def _hid(admin, name):
    return admin.execute("SELECT id FROM host WHERE name = %s", (name,)).fetchone()[0]


def _unlock(admin, name, task, n):
    from psycopg.types.json import Jsonb

    line = {
        "ts_text": "2026-02-01T00:00:00Z",
        "action": "unlock",
        "host_text": name,
        "by_user": "owner",
        "task": task,
        "key_order": ["ts", "action", "host", "by", "task"],
        "source": "api",
        "natural_key": f"{n:064x}:1",
    }
    admin.execute(
        "SELECT * FROM msm_lock_change(%s, 'UNLOCKED', %s, 'owner', '2026-02-01T00:00:00Z', %s)",
        (_hid(admin, name), task, Jsonb(line)),
    )


def test_force_delete_after_rename_purges_the_hosts_journal_and_every_former_name(env):
    client, admin = env
    delta = _hid(admin, "mr-delta-server")
    for n, text in enumerate(("mr-delta-server", "mr-delta", "mr-delta-server"), start=100):
        _audit(admin, delta, text, n)
    r = client.post(
        "/v1/hosts/mr-delta-server/rename",
        json={
            "new_name": "mr-kappa-box",
            "aliases": {"mr-delta": "mr-kappa", "delta-server": "kappa-server"},
            "secret_refs": "keep",
        },
        headers=bearer(RW),
    )
    assert r.status_code == 200, r.text
    r = _delete(client, "mr-kappa-box", force=True)
    assert r.status_code == 200, r.text
    assert r.json()["audit_rows_purged"] >= 4  # 3 journal rows of the host + the orphaned fixture row
    left = admin.execute("SELECT host_text FROM lock_audit").fetchall()
    assert not [t for (t,) in left if t in DELTA + KAPPA]
    for term in DELTA + KAPPA:
        assert _mentions(client, term) == [], term


def test_force_delete_scrubs_history_and_structured_mentions_of_other_owners(env):
    client, admin = env
    gamma, beta = _hid(admin, "mr-gamma-nas"), _hid(admin, "mr-beta-server")
    f.event(admin, None, kind="note", detail={"text": "moved mr-delta-server to rack 2"})
    f.event(admin, gamma, kind="note", task="copy from mr-delta")
    f.event(
        admin, None, kind="migration", action="unswitch", detail={"authorization": "re-import delta-server"}
    )
    _audit(admin, gamma, "mr-gamma-nas", 200, task="moved jobs from mr-delta-server")
    admin.execute(
        "UPDATE llm_server SET endpoint = 'http://mr-delta-server:8080/v1' WHERE host_id = %s", (beta,)
    )
    admin.execute(
        'UPDATE lock_exception SET fields = fields || \'{"purpose": "general, not on mr-delta"}\''
        " WHERE id = 'example-general'"
    )
    seqs = admin.execute("SELECT seq, natural_key FROM lock_audit WHERE host_id = %s", (gamma,)).fetchall()
    r = _delete(client, "mr-delta-server", force=True)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["scrubbed"] and all(isinstance(v, int) for v in body["scrubbed"].values())
    assert not [x for x in json.dumps(body["scrubbed"]).split('"') if x in DELTA]
    for term in DELTA:
        assert _mentions(client, term) == [], term
    task = admin.execute("SELECT task FROM lock_audit WHERE host_id = %s AND task IS NOT NULL", (gamma,))
    assert task.fetchone()[0] == "moved jobs from [former-server]"
    assert (
        admin.execute("SELECT seq, natural_key FROM lock_audit WHERE host_id = %s", (gamma,)).fetchall()
        == seqs
    )
    endpoint = admin.execute("SELECT endpoint FROM llm_server WHERE host_id = %s", (beta,)).fetchone()[0]
    assert endpoint == "http://[former-server]:8080/v1"
    general = next(e for e in _export(client)["lock_exceptions"] if e["id"] == "example-general")
    assert general["fields"]["purpose"] == "general, not on [former-server]"
    auth = admin.execute(
        "SELECT detail FROM event WHERE kind = 'migration' AND action = 'unswitch'"
    ).fetchone()
    assert auth[0] == {"authorization": "re-import [former-server]"}


def test_force_delete_scrubs_the_unlock_text_of_another_unlocked_host(env):
    client, admin = env
    _unlock(admin, "mr-alpha-server", "migrate jobs off mr-delta-server", 300)
    alpha = _hid(admin, "mr-alpha-server")
    seq = admin.execute("SELECT lock_seq FROM host_lock WHERE host_id = %s", (alpha,)).fetchone()[0]
    r = _delete(client, "mr-delta-server", force=True)
    assert r.status_code == 200, r.text
    row = admin.execute("SELECT state, unlocked_for, lock_seq FROM host_lock WHERE host_id = %s", (alpha,))
    assert row.fetchone() == ("UNLOCKED", "migrate jobs off [former-server]", seq)
    for term in DELTA:
        assert _mentions(client, term) == [], term


def test_a_mention_that_cannot_be_scrubbed_is_409_with_the_list_and_nothing_changes(env):
    client, admin = env
    f.service(admin, "mr-delta")  # a service named like the alias: the name CHECK refuses the placeholder
    before = _export(client)
    r = _delete(client, "mr-delta-server", force=True)
    assert r.status_code == 409, r.text
    assert r.json()["error"] == "unscrubbable-mentions"
    assert {(x["table"], x["field"]) for x in r.json()["mentions"]} == {("service", "name")}
    assert _export(client) == before


def test_an_unlocked_host_must_be_relocked_before_delete(env):
    client, admin = env
    r = _delete(client, "mr-alpha-server", force=True)
    assert r.status_code == 409 and r.json()["error"] == "relock-first"
    assert admin.execute("SELECT count(*) FROM host WHERE name = 'mr-alpha-server'").fetchone()[0] == 1


def test_force_delete_logs_one_warning_with_counts_and_no_name(env, caplog):
    client, _ = env
    caplog.set_level("INFO")
    r = _delete(client, "mr-delta-server", force=True)
    assert r.status_code == 200
    lines = [x for x in caplog.records if x.name == "msm.delete"]
    assert len(lines) == 1 and lines[0].levelname == "WARNING"
    text = lines[0].getMessage()
    assert "request_id=" in text and "host=1" in text
    ours = " ".join(x.getMessage() for x in caplog.records if x.name.startswith("msm"))
    assert ours and not [t for t in DELTA if t in ours]  # (httpx itself logs the request URL)


def test_the_app_role_cannot_scrub_a_current_name_or_purge_a_live_journal_row(env, fresh_db):
    import psycopg

    _, admin = env
    alpha = _hid(admin, "mr-alpha-server")
    _audit(admin, alpha, "mr-alpha-server", 400)
    seq = admin.execute("SELECT max(seq) FROM lock_audit WHERE host_id = %s", (alpha,)).fetchone()[0]
    for stmt, args in (
        ("SELECT * FROM msm_scrub_mentions(%s)", (["mr-alpha"],)),
        ("SELECT * FROM msm_scrub_mentions(%s)", ([""],)),
        ("SELECT msm_purge_audit_rows(%s)", ([seq],)),
    ):
        with (
            psycopg.connect(fresh_db, options="-c role=msm_app") as app,
            pytest.raises(psycopg.errors.InvalidParameterValue),
        ):
            app.execute(stmt, args)
    with psycopg.connect(fresh_db, options="-c role=msm_app") as app:
        app.execute("SET msm.scrub = 'on'")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute("UPDATE host_lock SET unlocked_for = 'x' WHERE host_id = %s", (alpha,))
