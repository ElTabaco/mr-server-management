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
    verification = dict(dict(beta["llm"]["layout"])["verification"])
    assert verification["last_verified_at"] == {"$yaml": "date", "v": "2026-01-15"}
    stored = admin.execute("SELECT layout FROM llm_server WHERE record_name = 'mr-beta-server'").fetchone()[0]
    assert dict(dict(stored)["verification"])["last_verified_at"] == {"$yaml": "date", "v": "2026-01-15"}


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


# ---------------------------------------------------------------- B7 rework (s1, i1, i2, e1, g1, a5, a7)

SQL_KEY = "port) VALUES ($1, $2, $3, 2222) --"
SUBSELECT_KEY = "port) VALUES ($1, $2, $3, (SELECT 4000 + count(*)::int FROM pg_catalog.pg_roles)) --"


def _alpha(doc: dict) -> dict:
    return next(h for h in doc["hosts"] if h["name"] == "mr-alpha-server")


def _plant_key(doc: dict, where: str, key: str, value=22) -> None:
    alpha = _alpha(doc)
    if where == "access":
        alpha["access"][0][key] = value
    elif where == "doc_link":
        alpha["doc_links"].append({"kind": "vault", "target": "x.md", "title": "x", key: value})
    elif where == "interface":
        alpha["interfaces"][0][key] = value
    elif where == "event":
        alpha["events"].append({"kind": "note", "ord": 0, "detail": {}, key: value})
    elif where == "service":
        doc["services"][0][key] = value
    elif where == "lane":
        doc["lock_exceptions"][0]["lanes"][0][key] = value
    else:
        alpha[key] = value


KEYSET = {"doc_link": "doc_link", "access": "access", "interface": "interface", "event": "event"}
KEY_CASES = [
    pytest.param(where, key, id=f"{where}-{kid}")
    for where in ("access", "doc_link", "interface", "event", "service", "lane", "host")
    for kid, key in (
        ("sql", SQL_KEY),
        ("subselect", SUBSELECT_KEY),
        ("host_id", "host_id"),
        ("ord", "ord"),
        ("id", "id"),
    )
    if key not in snapshot.KEYS[KEYSET.get(where, where)]
]


@pytest.mark.parametrize(("where", "key"), KEY_CASES)
def test_a_document_key_never_becomes_sql_and_the_db_is_unchanged(env, where, key):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    _plant_key(doc, where, key, 999)
    r = _import(client, doc)
    assert r.status_code == 422, r.text
    assert r.json()["error"] == "invalid-snapshot"
    assert any(i["kind"] == "unknown_key" for i in r.json()["issues"])
    assert key not in r.text or key in ("id", "ord")
    assert (
        _count(admin, "host") == 0 and _count(admin, "access_method") == 0 and _count(admin, "doc_link") == 0
    )


class _Recorder:
    def __init__(self) -> None:
        self.sql: list[str] = []

    def execute(self, query, params=()):
        self.sql.append(query.as_string(None) if hasattr(query, "as_string") else query)
        return self

    def fetchone(self):
        return (1,)


def test_insert_refuses_every_column_outside_the_table_allow_list():
    """Sweep over every table the import writes: a column outside the fixed allow-list never reaches SQL."""
    assert set(snapshot_io.INSERT_COLUMNS) >= {
        "host_alias",
        "network_interface",
        "access_method",
        "ssh_host_option",
        "artifact_entry",
        "vault_row",
        "doc_link",
        "hardware",
        "os_info",
        "storage_volume",
        "llm_server",
        "event",
        "lock_audit",
        "artifact_text",
        "host_group",
        "host",
        "service",
        "lock_exception",
        "lock_exception_lane",
    }
    for table, cols in snapshot_io.INSERT_COLUMNS.items():
        conn = _Recorder()
        snapshot_io._insert(conn, table, dict.fromkeys(cols[:1], 1))
        assert conn.sql and '"' + cols[0] + '"' in conn.sql[0]
        for bad in (SQL_KEY, "id", "created_at", "nope"):
            if bad in cols:
                continue
            with pytest.raises(ValueError, match="column"):
                snapshot_io._insert(_Recorder(), table, {cols[0]: 1, bad: 2})
    with pytest.raises(ValueError, match="table"):
        snapshot_io._insert(_Recorder(), "pg_authid", {"rolname": "x"})


def test_host_rows_build_access_and_links_from_fixed_columns_and_server_keys_win():
    """Defence in depth even without validate: extra keys are dropped, host_id/ord come from the server."""
    conn = _Recorder()
    h = snapshot.normalize({"hosts": [{"name": "mr-x", "group": "g"}]})["hosts"][0]
    h["access"] = [{"protocol": "ssh", "port": 22, SQL_KEY: 1, "host_id": 999, "ord": 7}]
    h["doc_links"] = [{"kind": "vault", "target": "t", "host_id": 999, "group_id": 3, SQL_KEY: 1}]
    snapshot_io._host_rows(conn, h, 5)
    text = "\n".join(conn.sql)
    assert SQL_KEY not in text and "group_id" not in text


def test_a_service_without_kind_and_alias_references_are_422(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    del doc["services"][0]["kind"]
    alias = _alpha(doc)["aliases"][0]
    doc["lock_exceptions"][0]["lanes"][0]["host"] = alias
    r = _import(client, doc)
    assert r.status_code == 422
    paths = {i["path"] for i in r.json()["issues"]}
    assert "$.services[0].kind" in paths and "$.lock_exceptions[0].lanes[0].host" in paths
    assert _count(admin, "host") == 0


def test_an_initial_import_after_the_switch_is_409_even_into_an_empty_db(env):
    client, admin = env
    admin.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
    doc = copy.deepcopy(EXPECTED)
    for h in doc["hosts"]:
        h["lock"] = None
    doc["lock_audit"] = []
    r = _import(client, doc)
    assert r.status_code == 409 and r.json()["error"] == "switched"
    assert _count(admin, "host") == 0


def test_sqlstate_55000_from_the_database_is_409(env, monkeypatch):
    client, admin = env

    def racing(conn, doc, *, replace=False):
        admin.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
        admin.commit()
        conn.execute("SELECT msm_import_reset()")

    monkeypatch.setattr(snapshot_io, "import_initial", racing)
    r = _import(client)
    assert r.status_code == 409 and r.json() == {"error": "switched", "sqlstate": "55000"}


def test_a_db_data_error_does_not_echo_the_value(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    bad = "abc-not-a-number"
    _alpha(doc)["hardware"] = {"cpu_cores": bad, "attributes": {}, "sources": {"cpu_cores": f.source()}}
    r = _import(client, doc)
    assert r.status_code == 422 and r.json()["error"] == "db-constraint"
    assert bad not in r.text and "message" not in r.json()
    assert _count(admin, "host") == 0


def test_a_non_null_lock_seq_is_refused(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    _alpha(doc)["lock"]["lock_seq"] = 5
    r = _import(client, doc)
    assert r.status_code == 422
    assert {
        "path": "$.hosts[0].lock.lock_seq",
        "kind": "import",
        "reason": "lock_seq is set by the database",
    } in (r.json()["issues"])
    assert _count(admin, "host") == 0


def test_a_host_without_lock_is_imported_locked_and_reported(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    gamma = next(h for h in doc["hosts"] if h["name"] == "mr-gamma-nas")
    gamma["lock"] = None
    r = _import(client, doc)
    assert r.status_code == 200, r.text
    assert r.json()["imported"]["locked_by_default"] == ["mr-gamma-nas"]
    state = admin.execute(
        "SELECT l.state, l.lock_seq FROM host_lock l JOIN host h ON h.id = l.host_id"
        " WHERE h.name = 'mr-gamma-nas'"
    ).fetchone()
    assert state == ("LOCKED", 0)


def test_a_deeply_nested_body_is_422_not_500(env):
    client, admin = env
    doc = copy.deepcopy(EXPECTED)
    deep: list = []
    node = deep
    for _ in range(3000):
        node.append([])
        node = node[0]
    _alpha(doc)["attributes"]["deep"] = deep
    r = client.post(
        "/v1/import/initial",
        content=json.dumps(doc, check_circular=False),
        headers=bearer(RW) | {"content-type": "application/json"},
    )
    assert r.status_code in (400, 422), r.status_code
    assert _count(admin, "host") == 0


def test_replace_keeps_host_less_events_and_records_the_reset(env):
    client, admin = env
    assert _import(client).status_code == 200
    admin.execute(
        "INSERT INTO event (host_id, kind, action, detail) VALUES (NULL, 'migration', 'unswitch', '{}')"
    )
    admin.commit()
    assert _import(client, replace=True).status_code == 200
    rows = admin.execute("SELECT kind, action FROM event WHERE host_id IS NULL ORDER BY id").fetchall()
    assert rows == [("migration", "unswitch"), ("migration", "import-reset")]


def test_import_lock_links_only_the_hosts_last_unlock_or_import_row(env):
    _, admin = env
    gid = f.group(admin, "cluster")
    hid = f.host(admin, "mr-omega-server", group_id=gid)
    seqs = []
    for n, action in enumerate(("unlock", "lock"), 1):
        seqs.append(
            admin.execute(
                "INSERT INTO lock_audit (ts_text, action, host_id, host_text, source, natural_key)"
                " VALUES ('2026-01-01T00:00:00Z', %s, %s, 'mr-omega-server', 'import', %s) RETURNING seq",
                (action, hid, "0" * 64 + f":{n}"),
            ).fetchone()[0]
        )
    admin.execute("SET ROLE msm_app")
    try:
        for seq in seqs:  # the old unlock row (not the last) and the last row (a lock): both refused
            with pytest.raises(errors.CheckViolation), admin.transaction():
                admin.execute(
                    "SELECT msm_import_lock(%s, 'UNLOCKED', 't', NULL, NULL, '{}', '{}', %s)", (hid, seq)
                )
    finally:
        admin.execute("RESET ROLE")


def test_a_replace_is_logged_with_the_request_id_and_counts(env, caplog):
    client, admin = env
    assert _import(client).status_code == 200
    caplog.set_level("WARNING", logger="msm.import")
    r = _import(client, replace=True)
    assert r.status_code == 200
    lines = [rec.getMessage() for rec in caplog.records if rec.name == "msm.import"]
    assert any(r.headers["x-request-id"] in line and "replace" in line and "hosts=" in line for line in lines)
