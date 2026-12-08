"""T12: POST /v1/import/initial (+ ?replace=true before the switch) and POST /v1/import/diff (read-only).
The API runs as msm_app (libpq `-c role=msm_app`), so the import works with the production grants."""

import copy
import json
from pathlib import Path

import factories as f
import pytest
from psycopg import errors
from test_api_core import RO, RW, bearer, make_client
from test_api_export import expected_with_catalogue

from msm_api import snapshot_io
from msm_inventory import snapshot

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
GHP = "ghp_" + "A1b2C3d4E5" * 4


@pytest.fixture
def env(fresh_db):
    """(client as msm_app, superuser connection) on a migrated, empty database."""
    with f.migrated(fresh_db) as admin:
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def _import(client, doc=EXPECTED, replace=False, token=RW):
    url = "/v1/import/initial" + ("?replace=true" if replace else "")
    return client.post(url, json=doc, headers=bearer(token))


def _export(client) -> dict:
    r = client.get("/v1/export", headers=bearer(RO))
    assert r.status_code == 200
    return snapshot.normalize(r.json())


def _count(admin, table: str) -> int:
    return admin.execute(f"SELECT count(*) FROM {table}").fetchone()[0]  # noqa: S608


# ---------------------------------------------------------------- initial import


def test_initial_import_then_export_equals_the_input(env):
    client, admin = env
    r = _import(client)
    assert r.status_code == 200, r.text
    assert r.json()["imported"]["hosts"] == len(EXPECTED["hosts"])
    assert _export(client) == expected_with_catalogue(admin)
    assert admin.execute("SELECT current_setting('is_superuser')").fetchone()[0] == "on"  # admin, not the API


def test_a_second_initial_import_is_409(env):
    client, admin = env
    assert _import(client).status_code == 200
    before = _export(client)
    r = _import(client)
    assert r.status_code == 409 and r.json()["error"] == "not-empty"
    assert _export(client) == before


def test_replace_works_before_the_switch_and_is_refused_after(env):
    client, admin = env
    assert _import(client).status_code == 200
    changed = copy.deepcopy(EXPECTED)
    changed["groups"][0]["description"] = "replaced description"
    changed["hosts"] = [h for h in changed["hosts"] if h["name"] != "mr-zeta-device"]
    changed["lock_audit"] = [a for a in changed["lock_audit"] if a["line"].get("host") != "mr-zeta-device"]
    for i, a in enumerate(changed["lock_audit"], 1):
        a["seq"] = i
    r = _import(client, changed, replace=True)
    assert r.status_code == 200, r.text
    assert _export(client) == expected_with_catalogue(admin, changed)
    admin.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
    before = _export(client)
    r = _import(client, EXPECTED, replace=True)
    assert r.status_code == 409 and r.json()["error"] == "switched"
    assert _export(client) == before


def test_the_reset_and_lock_functions_refuse_after_the_switch(env):
    _, admin = env
    admin.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
    admin.execute("SET ROLE msm_app")
    try:
        with pytest.raises(errors.ObjectNotInPrerequisiteState), admin.transaction():
            admin.execute("SELECT msm_import_reset()")
        with pytest.raises(errors.ObjectNotInPrerequisiteState), admin.transaction():
            admin.execute("SELECT msm_import_lock(1, 'LOCKED', NULL, NULL, NULL, '{}', '{}', 0)")
    finally:
        admin.execute("RESET ROLE")


def test_the_ro_token_cannot_import(env):
    client, admin = env
    assert _import(client, token=RO).status_code == 403
    assert _count(admin, "host") == 0


def test_an_unlocked_host_without_a_journal_line_gets_an_import_audit_row(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    doc["lock_audit"] = [a for a in doc["lock_audit"] if a["line"].get("action") != "unlock"]
    for i, a in enumerate(doc["lock_audit"], 1):
        a["seq"] = i
    assert _import(client, doc).status_code == 200
    out = _export(client)
    alpha = next(h for h in out["hosts"] if h["name"] == "mr-alpha-server")
    assert alpha["lock"]["state"] == "UNLOCKED" and alpha["lock"]["lock_seq"] is None
    extra = out["lock_audit"][len(doc["lock_audit"]) :]
    assert [(a["line"]["action"], a["line"]["host"], a["source"]) for a in extra] == [
        ("import", "mr-alpha-server", "import")
    ]
    assert extra[0]["line"]["state"] == "UNLOCKED" and extra[0]["line"]["task"] == "example-task"


def test_the_yaml_date_tag_survives_the_db_round_trip(env):
    client, admin = env
    assert _import(client).status_code == 200
    beta = next(h for h in _export(client)["hosts"] if h["name"] == "mr-beta-server")
    assert ["last_verified", {"$yaml": "date", "v": "2026-01-15"}] in beta["llm"]["layout"]
    stored = admin.execute("SELECT layout FROM llm_server WHERE record_name = 'mr-beta-server'").fetchone()[0]
    assert ["last_verified", {"$yaml": "date", "v": "2026-01-15"}] in stored


# ---------------------------------------------------------------- refusals before the DB is touched


def _plant(doc: dict, where: str) -> str:
    hosts = {h["name"]: h for h in doc["hosts"]}
    if where == "host.role":
        hosts["mr-alpha-server"]["role"] = GHP
        return "$.hosts[0].role"
    if where == "exception.field":
        doc["lock_exceptions"][0]["fields"]["purpose"] = GHP
        return ".fields.purpose"
    if where == "audit.line":
        doc["lock_audit"][0]["line"]["by"] = GHP
        return "$.lock_audit[0].line.by"
    if where == "llm.layout":
        hosts["mr-beta-server"]["llm"]["layout"].append(["note", GHP])
        return ".llm.layout"
    hosts["mr-gamma-nas"]["attributes"]["serial"] = GHP
    return ".attributes.serial"


@pytest.mark.parametrize(
    "where", ["host.role", "exception.field", "audit.line", "llm.layout", "host.attribute"]
)
@pytest.mark.parametrize("replace", [False, True], ids=["initial", "replace"])
def test_a_secret_shaped_value_anywhere_is_422_naming_the_path_and_the_db_is_unchanged(env, where, replace):
    client, admin = env
    if replace:
        assert _import(client).status_code == 200
    before = _export(client)
    doc = copy.deepcopy(EXPECTED)
    path = _plant(doc, where)
    r = _import(client, doc, replace=replace)
    assert r.status_code == 422
    body = r.json()
    assert body["error"] == "invalid-snapshot"
    assert any(i["kind"] == "secret" and path in i["path"] for i in body["issues"]), body
    assert GHP not in r.text
    assert _export(client) == before


def test_a_db_constraint_violation_is_422_and_rolls_back(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    doc["hosts"][0]["entity_type"] = "no-such-type"
    r = _import(client, doc)
    assert r.status_code == 422 and r.json()["error"] == "db-constraint"
    assert _count(admin, "host") == 0 and _count(admin, "host_group") == 0


def test_a_lock_version_other_than_the_database_one_is_422(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    doc["settings"]["lock.version"] = 2
    r = _import(client, doc)
    assert r.status_code == 422 and r.json()["error"] == "settings"
    assert _count(admin, "host") == 0


# ---------------------------------------------------------------- diff


def test_diff_of_the_equal_snapshot_is_empty_and_changes_are_listed_by_path(env):
    client, admin = env
    assert _import(client).status_code == 200
    before = _export(client)
    r = client.post("/v1/import/diff", json=EXPECTED, headers=bearer(RW))
    assert r.status_code == 200 and r.json() == {"drift": []}
    changed = copy.deepcopy(EXPECTED)
    hosts = {h["name"]: h for h in changed["hosts"]}
    hosts["mr-alpha-server"]["role"] = "changed role"
    hosts["mr-alpha-server"]["aliases"] = []
    changed["hosts"].remove(hosts["mr-zeta-device"])
    changed["groups"].append({"name": "zz-new", "sort_order": 99})
    r = client.post("/v1/import/diff", json=changed, headers=bearer(RW))
    assert r.status_code == 200
    drift = {(d["path"], d["change"]) for d in r.json()["drift"]}
    assert ("$.hosts[mr-alpha-server].role", "changed") in drift
    assert ("$.hosts[mr-alpha-server].aliases[0]", "removed") in drift
    assert ("$.hosts[mr-zeta-device]", "removed") in drift
    assert ("$.groups[zz-new]", "added") in drift
    assert _export(client) == before


def test_diff_refuses_an_invalid_snapshot_and_never_writes(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    _plant(doc, "host.role")
    r = client.post("/v1/import/diff", json=doc, headers=bearer(RW))
    assert r.status_code == 422 and GHP not in r.text
    assert _count(admin, "host") == 0


def test_the_diff_function_keys_named_lists_by_identity():
    a = snapshot.normalize({"hosts": [{"name": "x", "role": "a"}, {"name": "y"}]})
    b = snapshot.normalize({"hosts": [{"name": "y"}, {"name": "x", "role": "b"}]})
    assert snapshot_io.diff(a, a) == []
    assert snapshot_io.diff(b, a) == [{"path": "$.hosts[x].role", "change": "changed"}]


def test_the_import_tests_really_run_as_msm_app(env):
    client, _ = env
    with client.app.state.db.connection() as conn:
        assert conn.execute("SELECT current_user, current_setting('is_superuser')").fetchone() == (
            "msm_app",
            "off",
        )
