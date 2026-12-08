"""T13: /v1/hosts - list (group/entity_type filters), get by name or alias, create with the e5 defaults, PUT,
PATCH; lock fields refused (a2); source stamping of changed facts (c2-e5). The API runs as msm_app."""

import copy
import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, RW, bearer, make_client

from msm_inventory import validate

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
CORPUS = json.loads((Path(__file__).resolve().parent / "data" / "malicious_corpus.json").read_text("utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
NEW_HOST = {
    "name": "mr-omega-server",
    "group": "media",
    "aliases": ["mr-omega"],
    "role": "example spare",
    "interfaces": [{"ip": "192.0.2.60", "is_primary": True}],
    "access": [{"protocol": "ssh", "port": 22, "sudo_secret_ref": "MR_OMEGA_SUDO_PASSWORD"}],
    "ssh_options": [["HostName", "192.0.2.60"], ["User", "svcuser"]],
}


@pytest.fixture
def env(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


@pytest.fixture(scope="module")
def shared_env(pg_server):
    """One seeded database for the refusal-only corpus cases (nothing is written when they pass)."""
    dsn = pg_server.create_db()
    try:
        with f.migrated(dsn) as admin:
            dbseed.seed(admin, EXPECTED)
            client = make_client(dsn, **APP_ROLE)
            try:
                yield client, admin
            finally:
                client.app.state.db.close()
    finally:
        pg_server.drop_db(dsn)


def _get(client, name, token=RO):
    return client.get(f"/v1/hosts/{name}", headers=bearer(token))


def _export(client) -> dict:
    return client.get("/v1/export", headers=bearer(RO)).json()


def _host_count(admin) -> int:
    return admin.execute("SELECT count(*) FROM host").fetchone()[0]


# ---------------------------------------------------------------- read


def test_list_with_group_and_entity_type_filters(env):
    client, _ = env
    r = client.get("/v1/hosts", headers=bearer(RO))
    assert [h["name"] for h in r.json()] == sorted(h["name"] for h in EXPECTED["hosts"])
    media = client.get("/v1/hosts?group=media", headers=bearer(RO)).json()
    assert [h["name"] for h in media] == ["mr-epsilon-device", "mr-zeta-device"]
    assert len(client.get("/v1/hosts?entity_type=server", headers=bearer(RO)).json()) == 7
    assert client.get("/v1/hosts?entity_type=nas", headers=bearer(RO)).json() == []
    assert client.get("/v1/hosts?group=no-such-group", headers=bearer(RO)).json() == []


def test_get_by_name_or_alias_returns_the_snapshot_form(env):
    client, _ = env
    by_name = _get(client, "mr-delta-server").json()
    assert _get(client, "delta-server").json() == by_name
    assert by_name == next(h for h in _export(client)["hosts"] if h["name"] == "mr-delta-server")
    r = _get(client, "mr-omega-nas")
    assert r.status_code == 404 and r.json() == {"error": "host-not-found"}


# ---------------------------------------------------------------- create


def test_create_applies_the_e5_defaults(env):
    client, admin = env
    r = client.post("/v1/hosts", json=NEW_HOST, headers=bearer(RW))
    assert r.status_code == 201, r.text
    host = r.json()
    assert host["name"] == "mr-omega-server" and host["entity_type"] == "server"
    assert host["lock"]["state"] == "LOCKED"
    audit = _export(client)["lock_audit"][-1]
    assert host["lock"]["lock_seq"] == audit["seq"]
    assert (audit["line"]["action"], audit["line"]["host"], audit["line"]["state"], audit["source"]) == (
        "add",
        "mr-omega-server",
        "LOCKED",
        "api",
    )
    assert audit["line"]["group"] == "media" and audit["line"]["ip"] == "192.0.2.60"
    # per group (ssh config, vault table): group max + 10; file-wide (registry, ssh-sudo): file max + 10
    assert host["artifacts"] == {
        "lock_registry": {"sort_order": 80, "names": [], "comment_before": []},
        "server_groups": {"sort_order": 30, "names": [], "comment_before": []},
        "ssh_config": {"sort_order": 20, "names": ["mr-omega-server", "mr-omega"], "comment_before": []},
        "ssh_sudo": {"sort_order": 60, "names": ["mr-omega-server", "mr-omega"], "comment_before": []},
    }
    assert host["sources"]["role"]["kind"] == "api"
    assert host["sources"]["role"]["ref"].startswith("api:POST /v1/hosts:")
    assert host["interfaces"][0]["sources"]["ip"]["kind"] == "api"
    assert _get(client, "mr-omega").json() == host


def test_create_without_ssh_access_has_only_the_registry_and_vault_entries(env):
    client, _ = env
    body = {"name": "mr-omega-device", "group": "lab", "access": [{"protocol": "adb", "port": 5555}]}
    host = client.post("/v1/hosts", json=body, headers=bearer(RW)).json()
    assert set(host["artifacts"]) == {"lock_registry", "server_groups"}
    assert host["artifacts"]["server_groups"]["sort_order"] == 20


def test_create_refuses_a_taken_name_or_alias(env):
    client, admin = env
    n = _host_count(admin)
    r = client.post("/v1/hosts", json=NEW_HOST | {"name": "mr-alpha"}, headers=bearer(RW))
    assert r.status_code == 409 and r.json()["error"] == "name-taken"
    r = client.post("/v1/hosts", json=NEW_HOST | {"aliases": ["mr-beta-server"]}, headers=bearer(RW))
    assert r.status_code == 409
    assert _host_count(admin) == n


def test_unknown_entity_type_or_group_is_422(env):
    client, admin = env
    n = _host_count(admin)
    r = client.post("/v1/hosts", json=NEW_HOST | {"entity_type": "no-such-type"}, headers=bearer(RW))
    assert r.status_code == 422
    r = client.post("/v1/hosts", json=NEW_HOST | {"group": "no-such-group"}, headers=bearer(RW))
    assert r.status_code == 422
    assert _host_count(admin) == n


# ---------------------------------------------------------------- lock fields (a2)


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", "/v1/hosts", NEW_HOST | {"lock": {"state": "UNLOCKED"}}),
        ("post", "/v1/hosts", NEW_HOST | {"lock_seq": 3}),
        ("put", "/v1/hosts/mr-gamma-nas", {"group": "cluster", "lock": {"state": "UNLOCKED"}}),
        ("put", "/v1/hosts/mr-gamma-nas", {"group": "cluster", "lock_seq": 9}),
        ("patch", "/v1/hosts/mr-gamma-nas", {"lock": {"state": "UNLOCKED"}}),
        ("patch", "/v1/hosts/mr-gamma-nas", {"interfaces": [{"ip": "192.0.2.30", "lock_seq": 1}]}),
    ],
    ids=["post-lock", "post-lock_seq", "put-lock", "put-lock_seq", "patch-lock", "patch-nested-lock_seq"],
)
def test_lock_fields_in_a_write_are_422_and_the_db_is_unchanged(env, method, path, body):
    client, _ = env
    before = _export(client)
    r = getattr(client, method)(path, json=body, headers=bearer(RW))
    assert r.status_code == 422 and r.json()["error"] == "lock-fields"
    assert _export(client) == before


def test_the_ro_token_cannot_write(env):
    client, _ = env
    assert (
        client.put("/v1/hosts/mr-gamma-nas", json={"group": "cluster"}, headers=bearer(RO)).status_code == 403
    )
    assert client.patch("/v1/hosts/mr-gamma-nas", json={"role": "x"}, headers=bearer(RO)).status_code == 403
    assert client.post("/v1/hosts", json=NEW_HOST, headers=bearer(RO)).status_code == 403


# ---------------------------------------------------------------- malicious corpus


def _payload(kind: str, value: str) -> dict | None:
    body = copy.deepcopy(NEW_HOST)
    if kind == "host_name":
        body["name"] = value
    elif kind == "alias":
        body["aliases"] = [value]
    elif kind == "group_name":
        body["group"] = value
    elif kind == "text":
        body["role"] = value
    elif kind == "secret_name":
        body["access"][0]["sudo_secret_ref"] = value
    elif kind == "attribute_key":
        body["attributes"] = {value: "x"}
    elif kind == "ssh_keyword":
        body["ssh_options"] = [[value, "yes"]]
    elif kind.startswith("ssh_option."):
        body["ssh_options"] = [[kind.split(".", 1)[1], value]]
    else:
        return None
    return body


MALICIOUS = [
    e for e in CORPUS["entries"] if e["expect"] == "reject" and _payload(e["kind"], e["value"]) is not None
]


@pytest.mark.parametrize("entry", MALICIOUS, ids=lambda e: f"{e['kind']}:{e['payload']}")
def test_every_malicious_corpus_value_is_422(shared_env, entry):
    client, admin = shared_env
    with pytest.raises(validate.ValidationError):
        validate.check(entry["kind"], entry["value"])
    n = _host_count(admin)
    r = client.post("/v1/hosts", json=_payload(entry["kind"], entry["value"]), headers=bearer(RW))
    assert r.status_code == 422, r.text
    assert _host_count(admin) == n


# ---------------------------------------------------------------- source stamping (c2-e5)


def test_put_changing_a_fact_without_sources_stamps_an_api_source(env):
    client, _ = env
    old = _get(client, "mr-gamma-nas").json()
    body = {k: old[k] for k in ("entity_type", "group", "aliases", "access", "ssh_options", "attributes")}
    body["interfaces"] = [{k: v for k, v in nic.items() if k != "sources"} for nic in old["interfaces"]]
    r = client.put("/v1/hosts/mr-gamma-nas", json=body | {"role": "archive box"}, headers=bearer(RW))
    assert r.status_code == 200, r.text
    new = r.json()
    assert new["role"] == "archive box"
    src = new["sources"]["role"]
    assert src["kind"] == "api" and src["ref"].startswith("api:PUT /v1/hosts/{name}:")
    assert src["at"] != old["sources"]["role"]["at"]
    assert (
        new["interfaces"][0]["sources"] == old["interfaces"][0]["sources"]
    )  # unchanged value keeps its source


def test_put_with_a_client_source_stores_that_source(env):
    client, _ = env
    old = _get(client, "mr-gamma-nas").json()
    mine = {"kind": "owner", "ref": "owner:note-2026-12", "at": "2026-12-08T10:00:00Z"}
    body = {"group": old["group"], "role": "archive box", "sources": {"role": mine}}
    r = client.put("/v1/hosts/mr-gamma-nas", json=body, headers=bearer(RW))
    assert r.status_code == 200 and r.json()["sources"]["role"] == mine


def test_patch_changes_only_the_given_fields_and_stamps_changed_interface_facts(env):
    client, _ = env
    old = _get(client, "mr-gamma-nas").json()
    r = client.patch(
        "/v1/hosts/mr-gamma-nas",
        json={"interfaces": [{"ip": "192.0.2.31", "is_primary": True}]},
        headers=bearer(RW),
    )
    assert r.status_code == 200, r.text
    new = r.json()
    assert new["interfaces"][0]["ip"] == "192.0.2.31"
    assert new["interfaces"][0]["sources"]["ip"]["kind"] == "api"
    assert new["interfaces"][0]["sources"]["ip"]["ref"].startswith("api:PATCH /v1/hosts/{name}:")
    for key in ("role", "aliases", "access", "ssh_options", "artifacts", "lock", "group", "sources"):
        assert new[key] == old[key], key


def test_put_and_patch_on_an_unknown_host_are_404(env):
    client, _ = env
    assert client.put("/v1/hosts/mr-omega-nas", json={"group": "lab"}, headers=bearer(RW)).status_code == 404
    assert client.patch("/v1/hosts/mr-omega-nas", json={"role": "x"}, headers=bearer(RW)).status_code == 404
