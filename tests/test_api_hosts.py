"""T13: /v1/hosts - list (group/entity_type filters), get by name or alias, create with the e5 defaults, PUT,
PATCH; lock fields refused (a2); source stamping of changed facts (c2-e5). The API runs as msm_app."""

import copy
import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from psycopg.types.json import Jsonb
from test_api_core import RO, RW, bearer, make_client

from msm_api import snapshot_io
from msm_api.models import WRITABLE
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


SECRET_KEY = "ghp_" + "k" * 36


@pytest.mark.parametrize(
    ("method", "path", "body"),
    [
        ("post", "/v1/hosts", NEW_HOST | {"attributes": {SECRET_KEY: {"lock_seq": 1}}}),
        ("put", "/v1/hosts/mr-gamma-nas", {"group": "cluster", "attributes": {SECRET_KEY: {"lock_seq": 1}}}),
        ("patch", "/v1/hosts/mr-gamma-nas", {"interfaces": [{SECRET_KEY: {"lock_seq": 1}}]}),
    ],
    ids=["post", "put", "patch"],
)
def test_a_secret_shaped_key_above_a_lock_field_is_never_echoed(env, method, path, body):
    """SEC-1 (issue #14 audit): the lock-fields answer lists paths; a secret-shaped key on such a path is
    refused as a secret first and never echoed."""
    client, _ = env
    before = _export(client)
    r = getattr(client, method)(path, json=body, headers=bearer(RW))
    assert r.status_code == 422, r.text
    assert SECRET_KEY not in r.text and "ghp_" not in r.text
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


# ---------------------------------------------------------------- B7 rework: no data loss (h1), sources (h2),
# artifact entries on update (h3 / B7-D1), error mapping (e1)


def _rich_gamma(admin) -> None:
    """gamma's interface gets dhcp/reservation, its access an attribute (as population will set them)."""
    hid = admin.execute("SELECT id FROM host WHERE name = 'mr-gamma-nas'").fetchone()[0]
    nic = admin.execute("SELECT id, sources FROM network_interface WHERE host_id = %s", (hid,)).fetchone()
    src = nic[1] | {"dhcp": f.source(), "reservation": f.source()}
    admin.execute(
        "UPDATE network_interface SET dhcp = true, reservation = false, sources = %s WHERE id = %s",
        (Jsonb(src), nic[0]),
    )
    admin.execute('UPDATE access_method SET attributes = \'{"jump": "none"}\' WHERE host_id = %s', (hid,))


def _diff_paths(before: dict, after: dict) -> set:
    return {d["path"] for d in snapshot_io.diff(before, after)}


def _writable(host: dict) -> dict:
    return {k: host[k] for k in WRITABLE}


def test_patch_role_keeps_dhcp_reservation_and_access_attributes(env):
    client, admin = env
    _rich_gamma(admin)
    before = _export(client)
    r = client.patch("/v1/hosts/mr-gamma-nas", json={"role": "archive box"}, headers=bearer(RW))
    assert r.status_code == 200, r.text
    changed = _diff_paths(before, _export(client))
    assert "$.hosts[mr-gamma-nas].role" in changed
    assert all(
        p == "$.hosts[mr-gamma-nas].role" or p.startswith("$.hosts[mr-gamma-nas].sources.role")
        for p in changed
    )


def test_put_of_the_fetched_host_keeps_dhcp_reservation_and_access_attributes(env):
    client, admin = env
    _rich_gamma(admin)
    before = _export(client)
    body = _writable(_get(client, "mr-gamma-nas").json()) | {"role": "archive box"}
    del body["sources"]["role"]
    r = client.put("/v1/hosts/mr-gamma-nas", json=body, headers=bearer(RW))
    assert r.status_code == 200, r.text
    changed = _diff_paths(before, _export(client))
    assert "$.hosts[mr-gamma-nas].role" in changed
    assert all(
        p == "$.hosts[mr-gamma-nas].role" or p.startswith("$.hosts[mr-gamma-nas].sources.role")
        for p in changed
    )


def test_a_changed_value_sent_back_with_its_old_source_gets_a_new_api_source(env):
    client, _ = env
    old = _get(client, "mr-gamma-nas").json()
    body = _writable(old) | {"role": "archive box"}  # the client re-sends every fetched source
    r = client.put("/v1/hosts/mr-gamma-nas", json=body, headers=bearer(RW))
    assert r.status_code == 200, r.text
    src = r.json()["sources"]["role"]
    assert src != old["sources"]["role"] and src["kind"] == "api"


def test_interfaces_keep_their_sources_by_identity_not_position(env):
    client, _ = env
    a = {"ifname": "eth0", "ip": "192.0.2.31", "is_primary": True}
    b = {"ifname": "eth1", "ip": "192.0.2.32"}
    own = {"kind": "survey", "ref": "survey:eth1", "at": "2026-12-01T00:00:00Z"}
    r = client.patch(
        "/v1/hosts/mr-gamma-nas", json={"interfaces": [a, b | {"sources": {"ip": own}}]}, headers=bearer(RW)
    )
    assert r.status_code == 200, r.text
    r = client.patch("/v1/hosts/mr-gamma-nas", json={"interfaces": [b, a]}, headers=bearer(RW))  # swapped
    by_name = {n["ifname"]: n for n in r.json()["interfaces"]}
    assert by_name["eth1"]["sources"]["ip"] == own and by_name["eth0"]["sources"]["ip"]["kind"] == "api"
    r = client.patch("/v1/hosts/mr-gamma-nas", json={"interfaces": [b]}, headers=bearer(RW))  # first removed
    assert r.json()["interfaces"][0]["sources"]["ip"] == own


@pytest.mark.parametrize("method", ["put", "patch"])
def test_changing_aliases_is_422_pointing_to_rename(env, method):
    client, _ = env
    before = _export(client)
    old = _get(client, "mr-delta-server").json()
    body = (_writable(old) if method == "put" else {}) | {"aliases": [*old["aliases"], "mr-delta-new"]}
    r = getattr(client, method)("/v1/hosts/mr-delta-server", json=body, headers=bearer(RW))
    assert r.status_code == 422 and r.json()["error"] == "use-rename"
    assert "/rename" in r.json()["detail"]
    assert _export(client) == before


def test_put_without_aliases_keeps_them(env):
    client, _ = env
    old = _get(client, "mr-delta-server").json()
    body = {k: v for k, v in _writable(old).items() if k != "aliases"}
    r = client.put("/v1/hosts/mr-delta-server", json=body, headers=bearer(RW))
    assert r.status_code == 200 and r.json()["aliases"] == old["aliases"]


def _artifacts(client, name):
    return _get(client, name).json()["artifacts"]


def test_adding_and_removing_ssh_access_and_sudo_ref_maintains_the_artifact_entries(env):
    client, _ = env
    body = {"name": "mr-omega-device", "group": "lab", "aliases": ["omega-dev"], "access": []}
    assert client.post("/v1/hosts", json=body, headers=bearer(RW)).status_code == 201
    assert set(_artifacts(client, "mr-omega-device")) == {"lock_registry", "server_groups"}
    ssh = {"protocol": "ssh", "port": 22}
    r = client.patch("/v1/hosts/mr-omega-device", json={"access": [ssh]}, headers=bearer(RW))
    assert r.status_code == 200, r.text
    arts = r.json()["artifacts"]
    lab_max = max(
        h["artifacts"]["ssh_config"]["sort_order"]
        for h in _export(client)["hosts"]
        if h["group"] == "lab" and "ssh_config" in h["artifacts"] and h["name"] != "mr-omega-device"
    )
    assert arts["ssh_config"] == {
        "sort_order": lab_max + 10,
        "names": ["mr-omega-device", "omega-dev"],
        "comment_before": [],
    }
    assert "ssh_sudo" not in arts
    sudo = ssh | {"sudo_secret_ref": "MR_OMEGA_SUDO_PASSWORD"}
    arts = client.patch("/v1/hosts/mr-omega-device", json={"access": [sudo]}, headers=bearer(RW)).json()[
        "artifacts"
    ]
    file_max = max(
        h["artifacts"]["ssh_sudo"]["sort_order"]
        for h in _export(client)["hosts"]
        if "ssh_sudo" in h["artifacts"] and h["name"] != "mr-omega-device"
    )
    assert arts["ssh_sudo"]["sort_order"] == file_max + 10
    assert arts["ssh_sudo"]["names"] == ["mr-omega-device", "omega-dev"]
    arts = client.patch("/v1/hosts/mr-omega-device", json={"access": [ssh]}, headers=bearer(RW)).json()[
        "artifacts"
    ]
    assert set(arts) == {"lock_registry", "server_groups", "ssh_config"}
    arts = client.patch("/v1/hosts/mr-omega-device", json={"access": []}, headers=bearer(RW)).json()[
        "artifacts"
    ]
    assert set(arts) == {"lock_registry", "server_groups"}


def test_a_group_change_renumbers_the_per_group_entries(env):
    client, _ = env
    old = _get(client, "mr-gamma-nas").json()
    target = "media" if old["group"] != "media" else "lab"
    hosts = [h for h in _export(client)["hosts"] if h["group"] == target]
    expect = {
        art: max([h["artifacts"][art]["sort_order"] for h in hosts if art in h["artifacts"]] or [0]) + 10
        for art in ("ssh_config", "server_groups")
        if art in old["artifacts"]
    }
    r = client.patch("/v1/hosts/mr-gamma-nas", json={"group": target}, headers=bearer(RW))
    assert r.status_code == 200, r.text
    arts = r.json()["artifacts"]
    assert {art: arts[art]["sort_order"] for art in expect} == expect
    for art in ("lock_registry", "ssh_sudo"):  # file-wide order: unchanged
        if art in old["artifacts"]:
            assert arts[art] == old["artifacts"][art]


def test_a_unique_violation_that_is_not_about_names_is_not_name_taken(env):
    client, _ = env
    nics = [{"ip": "192.0.2.31", "is_primary": True}, {"ip": "192.0.2.32", "is_primary": True}]
    r = client.patch("/v1/hosts/mr-gamma-nas", json={"interfaces": nics}, headers=bearer(RW))
    assert r.status_code == 409 and r.json()["error"] == "db-constraint"
    assert r.json()["constraint"] == "network_interface_one_primary"


def test_a_db_data_error_on_a_host_write_never_echoes_the_value(env):
    client, _ = env
    bad = "999.999.0.1"
    r = client.patch("/v1/hosts/mr-gamma-nas", json={"interfaces": [{"ip": bad}]}, headers=bearer(RW))
    assert r.status_code == 422 and bad not in r.text


@pytest.mark.parametrize("method", ["post", "put", "patch"])
def test_a_deeply_nested_host_body_is_422_not_500(env, method):
    client, admin = env
    deep: list = []
    node = deep
    for _ in range(3000):
        node.append([])
        node = node[0]
    body = (NEW_HOST if method == "post" else {"group": "media"}) | {"attributes": {"deep": deep}}
    path = "/v1/hosts" if method == "post" else "/v1/hosts/mr-gamma-nas"
    r = client.request(
        method.upper(),
        path,
        content=json.dumps(body),
        headers=bearer(RW) | {"content-type": "application/json"},
    )
    assert r.status_code in (400, 422), r.status_code


def test_host_reads_run_in_one_read_only_repeatable_read_snapshot(env, monkeypatch):
    """B7:a10 - list/get export several statements; one snapshot, no writes. PERF-1: GET /v1/hosts/{name}
    reads through snapshot_io.export_host, the list through snapshot_io.export."""
    client, _ = env
    seen = []
    real, real_one = snapshot_io.export, snapshot_io.export_host

    def setting(conn):
        seen.append(
            conn.execute(
                "SELECT current_setting('transaction_isolation'), current_setting('transaction_read_only')"
            ).fetchone()
        )

    def spy(conn):
        setting(conn)
        return real(conn)

    def spy_one(conn, host_id):
        setting(conn)
        return real_one(conn, host_id)

    monkeypatch.setattr(snapshot_io, "export", spy)
    monkeypatch.setattr(snapshot_io, "export_host", spy_one)
    assert client.get("/v1/hosts", headers=bearer(RO)).status_code == 200
    assert client.get("/v1/hosts/mr-delta-server", headers=bearer(RO)).status_code == 200
    assert seen == [("repeatable read", "on")] * 2


def test_an_unrelated_patch_keeps_a_non_conforming_artifact_entry_set(env):
    """B8:h3n - the create rule acts on access TRANSITIONS only, never on the absolute state."""
    client, admin = env
    gamma = admin.execute("SELECT id FROM host WHERE name = 'mr-gamma-nas'").fetchone()[0]
    f.artifact_entry(admin, gamma, "ssh_sudo", ["mr-gamma-nas"], sort_order=990)  # no sudo ref on gamma
    admin.execute("DELETE FROM artifact_entry WHERE host_id = %s AND artifact = 'server_groups'", (gamma,))
    before = _export(client)
    r = client.patch("/v1/hosts/mr-gamma-nas", json={"role": "archive box"}, headers=bearer(RW))
    assert r.status_code == 200, r.text
    after = next(h for h in _export(client)["hosts"] if h["name"] == "mr-gamma-nas")
    assert after["artifacts"] == next(h for h in before["hosts"] if h["name"] == "mr-gamma-nas")["artifacts"]


@pytest.mark.parametrize(
    "body",
    [
        {"group": "media", "attributes": {"k" * 9312: {"lock_seq": 1}}},
        {"group": "media", "attributes": {"x": "a" * (1 << 20)}},
    ],
    ids=["long-key", "long-value"],
)
def test_a_lock_field_body_with_huge_strings_is_refused_by_shape(body):
    """PERF-3: a host body beyond the shape limits is refused by fixed text before the lock-field paths and
    the secret scan run, nothing echoed."""
    from msm_api.models import HostWrite
    from msm_api.routes import hosts

    with pytest.raises(hosts._Refused) as exc:
        hosts._parse(HostWrite, body)
    answer = json.loads(exc.value.response.body)
    assert exc.value.response.status_code == 422 and answer["error"] == "invalid-host"
    assert answer["issues"][0]["path"] == "$" and answer["issues"][0]["kind"] == "structure"
    assert "kkkk" not in exc.value.response.body.decode()


def test_a_900_level_host_body_is_refused_before_the_whole_body_walks(monkeypatch):
    """PERF-3: nesting deeper than a host body can use is refused before lock_key_paths and the secret scan
    walk it. I14:r17: counted, not timed."""
    from msm_api.models import HostWrite
    from msm_api.routes import hosts

    calls = {"secret_guard.check": 0, "lock_key_paths": 0}
    real_check, real_paths = hosts.secret_guard.check, hosts.lock_key_paths

    def check(*args, **kwargs):
        calls["secret_guard.check"] += 1
        return real_check(*args, **kwargs)

    def paths(*args, **kwargs):
        calls["lock_key_paths"] += 1
        return real_paths(*args, **kwargs)

    monkeypatch.setattr(hosts.secret_guard, "check", check)
    monkeypatch.setattr(hosts, "lock_key_paths", paths)
    node: dict = {"lock_seq": 1}
    for _ in range(900):
        node = {"k" * 9312: node}
    with pytest.raises(hosts._Refused) as exc:
        hosts._parse(HostWrite, {"group": "media", "attributes": node})
    assert calls == {"secret_guard.check": 0, "lock_key_paths": 0}
    answer = json.loads(exc.value.response.body)
    assert answer["error"] == "invalid-host" and answer["issues"][0]["kind"] == "structure"


def test_every_fixture_host_is_inside_the_shape_limits():
    """PERF-3: the limits are far above real bodies - every host of the synthetic export passes them."""
    from msm_api import shape
    from msm_api.routes import hosts

    assert EXPECTED["hosts"]
    for host in EXPECTED["hosts"]:
        assert shape.refusal(host, hosts.LIMITS) is None, host["name"]
    tight = shape.Limits(depth=2, items=10_000, key=64, string=64, chars=1)
    assert shape.refusal(EXPECTED["hosts"], tight) is not None


# ---------------------------------------------------------------- PERF-1: per-host export

UNLOCK = {"task": "example-maintenance", "authorization": "Owner: ok für Wartung ✓ (2026-12-08)"}
OWNER_SOURCE = {"kind": "owner", "ref": "owner:2026-12-13", "at": "2026-12-13T10:00:00Z"}


def _varied_state(client) -> None:
    """Lock audit lines written through the API (lock_seq positions that are not 'import'), host:text events,
    facts and a new host, so the per-host export has every part to get right."""
    for path, body in (
        ("/v1/hosts/mr-gamma-nas/lock/unlock", UNLOCK),
        ("/v1/hosts/mr-gamma-nas/lock/relock", {"by": "hermes"}),
        ("/v1/hosts/mr-beta-server/lock/unlock", UNLOCK),
        ("/v1/hosts", NEW_HOST),
    ):
        r = client.post(path, json=body, headers=bearer(RW))
        assert r.status_code in (200, 201), r.text
    r = client.patch(
        "/v1/hosts/mr-alpha-server/vault-row",
        json={"cells": {"Access": "ssh key"}, "source": OWNER_SOURCE},
        headers=bearer(RW),
    )
    assert r.status_code == 200, r.text
    r = client.put(
        "/v1/hosts/mr-gamma-nas/facts",
        json={"hardware": {"model": "example-nas"}, "disks": [{"model": "example-hdd", "kind": "hdd"}]},
        headers=bearer(RW),
    )
    assert r.status_code == 200, r.text


def test_perf1_export_host_is_the_host_of_the_whole_export_byte_for_byte(env):
    """PERF-1: snapshot_io.export_host(conn, host_id) builds exactly the host object of snapshot_io.export
    (lock_seq as the journal position, events, facts, artifacts ...) - compared as JSON bytes for every
    host, on the fixture and after API writes."""
    client, admin = env
    for state in ("fixture", "after-writes"):
        if state == "after-writes":
            _varied_state(client)
        whole = snapshot_io.export(admin)
        ids = dict(admin.execute("SELECT name, id FROM host"))
        assert sorted(ids) == sorted(h["name"] for h in whole["hosts"])
        for picked in whole["hosts"]:
            one = snapshot_io.export_host(admin, ids[picked["name"]])
            same = json.dumps(one, ensure_ascii=False) == json.dumps(picked, ensure_ascii=False)
            assert same, picked["name"]
    assert any(h["lock"]["lock_seq"] for h in whole["hosts"])
    assert snapshot_io.export_host(admin, -1) is None


def test_perf1_the_host_routes_answer_without_a_whole_database_export(env, monkeypatch):
    """PERF-1: GET /v1/hosts/{name}, POST / PUT / PATCH /v1/hosts..., PATCH .../vault-row, PUT
    .../artifacts/{a} and PUT .../facts build their answer (and the old state) from the host alone; the answer
    is unchanged (equal to the host of GET /v1/export afterwards)."""
    client, _ = env
    calls = {"export": 0}
    real_export = snapshot_io.export

    def counting_export(conn):
        calls["export"] += 1
        return real_export(conn)

    monkeypatch.setattr(snapshot_io, "export", counting_export)
    requests = [
        ("get", "/v1/hosts/mr-gamma-nas", None),
        ("get", "/v1/hosts/mr-alpha", None),
        ("post", "/v1/hosts", NEW_HOST),
        ("patch", "/v1/hosts/mr-gamma-nas", {"role": "storage"}),
        ("put", "/v1/hosts/mr-omega-server", {k: v for k, v in NEW_HOST.items() if k != "name"}),
        (
            "patch",
            "/v1/hosts/mr-alpha-server/vault-row",
            {"cells": {"Access": "ssh"}, "source": OWNER_SOURCE},
        ),
        (
            "put",
            "/v1/hosts/mr-alpha-server/artifacts/ssh_config",
            {"comment_before": ["# mr-alpha-server: x"], "source": OWNER_SOURCE},
        ),
        ("put", "/v1/hosts/mr-gamma-nas/facts", {"hardware": {"model": "example-nas"}}),
    ]
    for method, path, body in requests:
        kwargs = {"headers": bearer(RW if method != "get" else RO)}
        if body is not None:
            kwargs["json"] = body
        before = calls["export"]
        r = getattr(client, method)(path, **kwargs)
        assert r.status_code in (200, 201), (path, r.text)
        assert calls["export"] == before, path
        whole = client.get("/v1/export", headers=bearer(RO)).json()  # counted, outside the route under test
        assert r.json() == next(h for h in whole["hosts"] if h["name"] == r.json()["name"]), path
