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


def test_the_app_role_cannot_set_the_scrub_flag_to_rewrite_an_unlock_text(env, fresh_db):
    import psycopg

    _, admin = env
    alpha = _hid(admin, "mr-alpha-server")
    with psycopg.connect(fresh_db, options="-c role=msm_app") as app:
        app.execute("SET msm.scrub = 'on'")
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute("UPDATE host_lock SET unlocked_for = 'x' WHERE host_id = %s", (alpha,))


# ---------------------------------------------------------------- B10 rework (B10:s1, s2, d1; B10-D1, B10-D3)


def _app(fresh_db):
    import psycopg

    return psycopg.connect(fresh_db, options="-c role=msm_app")


def _journal(admin) -> list:
    return admin.execute("SELECT * FROM lock_audit ORDER BY seq").fetchall()


def _events(admin) -> list:
    return admin.execute("SELECT * FROM event ORDER BY id").fetchall()


def _create(client, name):
    body = {"name": name, "group": "lab", "access": [{"protocol": "ssh", "port": 22}]}
    r = client.post("/v1/hosts", json=body, headers=bearer(RW))
    assert r.status_code == 201, r.text


def test_the_word_based_scrub_and_purge_functions_are_gone(env):
    _, admin = env
    for fn in (
        "msm_scrub_mentions(text[])",
        "msm_purge_audit_rows(bigint[])",
        "msm_purge_audit_mentions(text[])",
    ):
        assert admin.execute("SELECT to_regprocedure(%s)", (fn,)).fetchone()[0] is None, fn


def test_the_force_delete_function_needs_an_existing_locked_host(env, fresh_db):
    import psycopg

    _, admin = env
    alpha = _hid(admin, "mr-alpha-server")  # UNLOCKED in the fixture
    for arg, err in (
        (None, psycopg.errors.InvalidParameterValue),
        (987654, psycopg.errors.NoDataFound),
        (alpha, psycopg.errors.ObjectNotInPrerequisiteState),
    ):
        with _app(fresh_db) as app, pytest.raises(err):
            app.execute("SELECT * FROM msm_force_delete_host(%s)", (arg,))
    assert admin.execute("SELECT count(*) FROM host WHERE id = %s", (alpha,)).fetchone()[0] == 1


def test_the_force_delete_function_deletes_the_host_and_takes_no_word(env, fresh_db):
    import psycopg

    _, admin = env
    eta = f.host(admin, "eta-box")
    with _app(fresh_db) as app:
        rows = app.execute("SELECT * FROM msm_force_delete_host(%s)", (eta,)).fetchall()
        assert app.execute("SELECT count(*) FROM host WHERE id = %s", (eta,)).fetchone()[0] == 0
        assert all(r[3] in ("purged", "scrubbed", "refused") for r in rows)
        app.rollback()
    sig = admin.execute(
        "SELECT array_agg(pg_get_function_identity_arguments(oid)) FROM pg_proc WHERE proname = %s",
        ("msm_force_delete_host",),
    ).fetchone()[0]
    assert sig == ["p_host_id bigint"]  # one host id, no word list
    with _app(fresh_db) as app, pytest.raises(psycopg.errors.DataError):
        app.execute("SELECT * FROM msm_force_delete_host(%s)", (["unlock"],))


def test_the_app_role_cannot_redact_a_current_hosts_unlock_evidence(env, fresh_db):
    client, admin = env
    _unlock(admin, "mr-beta-server", "check the disks of owner", 500)  # by_user 'owner'
    beta = _hid(admin, "mr-beta-server")
    evidence = (
        "SELECT seq, ts_text, action, host_id, host_text, by_user, previous_state, exception_id, key_order,"
        " source, natural_key FROM lock_audit WHERE host_id = %s ORDER BY seq"
    )
    lock = "SELECT state, unlocked_at_text, lock_seq FROM host_lock WHERE host_id = %s"
    before = (admin.execute(evidence, (beta,)).fetchall(), admin.execute(lock, (beta,)).fetchone())
    owner = f.host(admin, "owner")
    with _app(fresh_db) as app:
        app.execute("SELECT * FROM msm_force_delete_host(%s)", (owner,)).fetchall()
        after = (app.execute(evidence, (beta,)).fetchall(), app.execute(lock, (beta,)).fetchone())
        assert after == before
        assert any(r[5] == "owner" for r in after[0])  # by_user is evidence, never rewritten
        app.rollback()
    snap = _export(client)
    r = _delete(client, "owner", force=True)
    assert r.status_code == 409, r.text
    assert r.json()["error"] == "unscrubbable-mentions"
    assert ("lock_audit", "by_user") in {(m["table"], m["field"]) for m in r.json()["mentions"]}
    assert _export(client) == snap


@pytest.mark.parametrize("word", ["unlock", "relock", "migration", "import", "exception-add", "rename"])
def test_force_delete_of_a_host_named_like_a_reserved_word_is_409_and_touches_nothing(env, word):
    client, admin = env
    _unlock(admin, "mr-beta-server", "check disks", 500)
    f.event(admin, None, kind="migration", action="unswitch", detail={"authorization": "re-import all"})
    f.host(admin, word)  # only an admin/import path can still hold such a name (B12:d2)
    journal, events, snap = _journal(admin), _events(admin), _export(client)
    r = _delete(client, word, force=True)
    assert r.status_code == 409, r.text
    assert r.json()["error"] == "reserved-name"
    assert (_journal(admin), _events(admin), _export(client)) == (journal, events, snap)


def test_scrubbing_never_touches_action_kind_or_lets_the_app_delete_migration_events(env, fresh_db):
    import psycopg

    _, admin = env
    theta = f.host(admin, "theta-box")  # first: only rows written while it exists are scrubbed (B12-D1)
    f.event(admin, None, kind="migration", action="unswitch", detail={"authorization": "drop theta-box"})
    gamma = _hid(admin, "mr-gamma-nas")
    _audit(admin, gamma, "mr-gamma-nas", 510, task="theta-box keeps the old disks")
    f.event(admin, gamma, kind="theta-box.audit", action="moved")  # closed columns: never rewritten
    with _app(fresh_db) as app:
        app.execute("SELECT * FROM msm_force_delete_host(%s)", (theta,)).fetchall()
        kinds = app.execute("SELECT kind, action, detail FROM event WHERE kind = 'migration'").fetchall()
        assert ("migration", "unswitch", {"authorization": "drop [former-server]"}) in kinds
        task = app.execute("SELECT action, task FROM lock_audit WHERE natural_key = %s", (f"{510:064x}:1",))
        assert task.fetchone() == ("relock", "[former-server] keeps the old disks")
        closed = app.execute("SELECT kind, action FROM event WHERE kind LIKE 'theta%%'").fetchall()
        assert closed == [("theta-box.audit", "moved")]
        with pytest.raises(psycopg.errors.CheckViolation):
            app.execute("DELETE FROM event WHERE kind = 'migration'")


def test_the_purge_removes_only_journal_rows_of_the_deleted_host(env, fresh_db):
    import psycopg

    client, admin = env
    admin.execute(  # a pushed line of a host the inventory does not know
        "INSERT INTO lock_audit (ts_text, action, host_id, host_text, source, natural_key)"
        " VALUES ('2026-01-05T00:00:00Z', 'unlock', NULL, 'omega-box', 'local', %s)",
        (f"{520:064x}:1",),
    )
    admin.execute(  # an exception journal row (B9-D1): no host
        "INSERT INTO lock_audit (ts_text, action, exception_id, authorization_text, source, natural_key)"
        " VALUES ('2026-01-05T00:00:00Z', 'exception-add', 'example-x', 'ok', 'api', %s)",
        (f"{521:064x}:1",),
    )
    eta = f.host(admin, "eta-box")
    _audit(admin, eta, "eta-box", 522)
    _audit(admin, None, "eta-box", 523)  # pushed before the host was known
    keep = {s for (s,) in admin.execute("SELECT seq FROM lock_audit")} - {
        s for (s,) in admin.execute("SELECT seq FROM lock_audit WHERE host_text = 'eta-box'")
    }
    with _app(fresh_db) as app:
        rows = app.execute("SELECT * FROM msm_force_delete_host(%s)", (eta,)).fetchall()
        assert len([r for r in rows if r[3] == "purged"]) == 2
        assert {s for (s,) in app.execute("SELECT seq FROM lock_audit")} == keep
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            app.execute("DELETE FROM lock_audit WHERE host_text = 'omega-box'")


def test_a_former_name_another_host_holds_now_is_not_scrubbed(env):
    client, admin = env
    iota = f.host(admin, "iota-box")
    f.event(admin, iota, kind="rename", detail={"old": "kappa-box", "new": "iota-box"})
    f.host(admin, "kappa-box")
    gamma = _hid(admin, "mr-gamma-nas")
    _audit(admin, gamma, "mr-gamma-nas", 530, task="kappa-box is the new jump host")
    r = _delete(client, "iota-box", force=True)
    assert r.status_code == 200, r.text
    task = admin.execute("SELECT task FROM lock_audit WHERE natural_key = %s", (f"{530:064x}:1",)).fetchone()
    assert task == ("kappa-box is the new jump host",)


def test_a_host_with_an_all_numeric_name_can_be_deleted(env):
    client, admin = env
    f.host(admin, "007")
    r = _delete(client, "007")
    assert r.status_code == 200, r.text
    assert admin.execute("SELECT count(*) FROM host WHERE name = '007'").fetchone()[0] == 0


def test_a_scrub_that_breaks_a_length_check_is_409_with_the_cell(env):
    client, admin = env
    gamma = _hid(admin, "mr-gamma-nas")
    _audit(admin, gamma, "mr-gamma-nas", 540, task=("disk " * 400)[:1990] + " eta-box")
    f.host(admin, "eta-box")
    journal, snap = _journal(admin), _export(client)
    r = _delete(client, "eta-box", force=True)
    assert r.status_code == 409, r.text
    assert r.json()["error"] == "unscrubbable-mentions"
    assert ("lock_audit", "task") in {(m["table"], m["field"]) for m in r.json()["mentions"]}
    assert (_journal(admin), _export(client)) == (journal, snap)


def test_force_delete_journals_each_exception_lane_removal(env):
    client, admin = env
    last = admin.execute("SELECT max(seq) FROM lock_audit").fetchone()[0]
    r = _delete(client, "mr-delta-server", force=True)
    assert r.status_code == 200, r.text
    rows = admin.execute(
        "SELECT action, exception_id, by_user, authorization_text, details, host_id, host_text"
        " FROM lock_audit"
        " WHERE action LIKE 'exception-%%' AND seq > %s ORDER BY seq",
        (last,),
    ).fetchall()
    assert sorted((a, e) for a, e, *_ in rows) == [
        ("exception-remove", "example-inference"),
        ("exception-update", "example-review"),
    ]
    review = next(e for e in _export(client)["lock_exceptions"] if e["id"] == "example-review")
    for action, _e, by, auth, details, host_id, host_text in rows:
        assert by == "api" and auth and host_id is None and host_text is None
        if action == "exception-update":
            assert details["fields"] == review["fields"]
        else:
            assert "fields" not in details
    lines = {j["line"]["action"]: j["line"] for j in r.json()["exception_journal"]}
    assert list(lines["exception-update"]["fields"]) == review["field_order"]
    assert not [t for t in DELTA if t in json.dumps(r.json()["exception_journal"])]


# ------------------------------------------------------------------ B12 follow-ups (B12-D1, b1, p1, d2)


def test_a_new_host_cannot_redact_an_older_unlock_record_of_a_current_host(env, fresh_db):
    """B12-D1 / B12:s1r: create a host named like a word of an OLDER record, force delete it -> the record
    keeps its words (only rows written while the deleted host held that name are scrubbed); the API
    refuses with 409 because the older mention stays (fail closed, nothing written)."""
    client, admin = env
    _unlock(admin, "mr-beta-server", "move zeta-box backups", 540)
    f.event(admin, None, kind="migration", action="unswitch", detail={"authorization": "zeta-box first"})
    lock = "SELECT unlocked_for, unlocked_by_text FROM host_lock WHERE host_id = %s"
    beta = _hid(admin, "mr-beta-server")
    before = (_journal(admin), _events(admin), admin.execute(lock, (beta,)).fetchone())
    zeta = f.host(admin, "zeta-box")
    with _app(fresh_db) as app:
        app.execute("SELECT * FROM msm_force_delete_host(%s)", (zeta,)).fetchall()
        task = app.execute("SELECT task FROM lock_audit WHERE natural_key = %s", (f"{540:064x}:1",))
        assert task.fetchone() == ("move zeta-box backups",)
        unswitch = app.execute("SELECT detail FROM event WHERE kind = 'migration'").fetchone()
        assert unswitch == ({"authorization": "zeta-box first"},)
        assert app.execute(lock, (beta,)).fetchone()[0] == "move zeta-box backups"  # host_lock text too
        app.rollback()
    snap = _export(client)
    r = _delete(client, "zeta-box", force=True)
    assert r.status_code == 409, r.text
    assert r.json()["error"] == "unscrubbable-mentions"
    assert (_journal(admin), _events(admin), admin.execute(lock, (beta,)).fetchone()) == before
    assert _export(client) == snap


def test_a_record_written_while_the_host_existed_is_still_scrubbed(env):
    client, admin = env
    _create(client, "zeta-box")
    _unlock(admin, "mr-beta-server", "move zeta-box backups", 541)
    r = _delete(client, "zeta-box", force=True)
    assert r.status_code == 200, r.text
    task = admin.execute("SELECT task FROM lock_audit WHERE natural_key = %s", (f"{541:064x}:1",)).fetchone()
    assert task == ("move [former-server] backups",)


def test_a_renamed_host_scrubs_its_new_name_only_from_rows_after_the_rename(env, fresh_db):
    client, admin = env
    _create(client, "iota-box")
    _unlock(admin, "mr-beta-server", "lambda-box and iota-box", 542)
    r = client.post("/v1/hosts/iota-box/rename", json={"new_name": "lambda-box"}, headers=bearer(RW))
    assert r.status_code == 200, r.text
    _audit(admin, _hid(admin, "mr-gamma-nas"), "mr-gamma-nas", 543, task="lambda-box is up")
    with _app(fresh_db) as app:
        app.execute("SELECT * FROM msm_force_delete_host(%s)", (_hid(admin, "lambda-box"),)).fetchall()
        tasks = dict(
            app.execute(
                "SELECT natural_key, task FROM lock_audit WHERE natural_key = ANY(%s)",
                ([f"{542:064x}:1", f"{543:064x}:1"],),
            ).fetchall()
        )
        assert tasks[f"{542:064x}:1"] == "lambda-box and [former-server]"  # iota-box held since creation
        assert tasks[f"{543:064x}:1"] == "[former-server] is up"


def test_backup_file_names_are_never_rewritten(env, fresh_db):
    """B12:b1: backup_run.file_name identifies a file - out of the scrub allow-list."""
    _, admin = env
    gz = f.host(admin, "gz")
    admin.execute(
        "INSERT INTO backup_run (started_at, file_name, status, message)"
        " VALUES (now(), 'msm-2026.sql.gz', 'ok', 'gz written')"
    )
    with _app(fresh_db) as app:
        app.execute("SELECT * FROM msm_force_delete_host(%s)", (gz,)).fetchall()
        row = app.execute("SELECT file_name, message FROM backup_run").fetchone()
        assert row == ("msm-2026.sql.gz", "[former-server] written")


def test_hostless_journal_rows_are_purged_by_name_equality_not_by_label(env, fresh_db):
    """B12:p1: 'lan' must not purge the pushed row of 'box.lan'; its own FQDN form 'lan.example' goes."""
    _, admin = env
    lan = f.host(admin, "lan")
    for n, text in ((550, "box.lan"), (551, "lan.example"), (552, "lan")):
        _audit(admin, None, text, n)
    with _app(fresh_db) as app:
        app.execute("SELECT * FROM msm_force_delete_host(%s)", (lan,)).fetchall()
        left = {t for (t,) in app.execute("SELECT host_text FROM lock_audit WHERE seq IS NOT NULL")}
        assert "box.lan" in left and "lan.example" not in left and "lan" not in left


def test_hostless_rows_pushed_before_the_host_existed_are_not_purged(env, fresh_db):
    _, admin = env
    _audit(admin, None, "omega-box", 553)  # a pushed line of a host the inventory never knew
    omega = f.host(admin, "omega-box")
    with _app(fresh_db) as app:
        rows = app.execute("SELECT * FROM msm_force_delete_host(%s)", (omega,)).fetchall()
        assert not [r for r in rows if r[3] == "purged"]
        assert (
            app.execute(
                "SELECT count(*) FROM lock_audit WHERE natural_key = %s", (f"{553:064x}:1",)
            ).fetchone()[0]
            == 1
        )


@pytest.mark.parametrize("word", ["unlock", "api", "import", "exception-add", "local", "migration"])
def test_a_reserved_word_is_refused_as_name_or_alias_at_create(env, word):
    """B12:d2: same 409 reserved-name as delete, nothing written."""
    client, admin = env
    snap = _export(client)
    for body in (
        {"name": word, "group": "lab"},
        {"name": "eta-box", "aliases": [word.lower()], "group": "lab"},
    ):
        r = client.post("/v1/hosts", json=body, headers=bearer(RW))
        assert r.status_code == 409, r.text
        assert r.json()["error"] == "reserved-name"
    assert _export(client) == snap


def test_a_reserved_word_is_refused_as_new_name_or_alias_at_rename(env):
    client, _ = env
    snap = _export(client)
    for body in (
        {"new_name": "relock"},
        {"new_name": "mr-delta-server", "aliases": {"mr-delta": "note"}},
    ):
        r = client.post("/v1/hosts/mr-delta-server/rename", json=body, headers=bearer(RW))
        assert r.status_code == 409, r.text
        assert r.json()["error"] == "reserved-name"
    assert _export(client) == snap


def test_data_values_do_not_reserve_a_word(env):
    """B12:d2: only the fixed vocabularies are reserved; an event kind or journal action present in the
    data no longer is (any rw client could otherwise make any host undeletable)."""
    _, admin = env
    f.event(admin, None, kind="eta-box", action="checkup")
    reserved = "SELECT msm_reserved_word(%s)"
    assert admin.execute(reserved, ("eta-box",)).fetchone()[0] is False
    assert admin.execute(reserved, ("checkup",)).fetchone()[0] is False
    assert admin.execute(reserved, ("Unlock ",)).fetchone()[0] is True
