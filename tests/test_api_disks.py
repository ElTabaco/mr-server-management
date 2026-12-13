"""P2-D8: physical disks through the API - export (`disks` host list of msm-snapshot/2),
PUT /v1/hosts/{name}/facts `disks` (full-list replace), the snapshot contract, import / export / diff round
trip, force delete counts, rename follow-ups and mentions. The API runs as msm_app. Synthetic names, RFC 5737
addresses only."""

import copy
import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, RW, bearer, make_client
from test_api_export import expected_with_catalogue

from msm_inventory import snapshot

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
GAMMA, DELTA = "mr-gamma-nas", "mr-delta-server"
NOTES = {
    "kind": "notes",
    "ref": "vault:Projects/Server-Groups.md#mr-gamma-nas:L74",
    "at": "2026-12-11T00:00:00Z",
}
HDD = {"model": "example-hdd-4t", "size_bytes": 4_000_000_000_000, "kind": "hdd", "rotational": True}
SSD = {"model": "example-ssd-500", "size_bytes": 500_000_000_000, "kind": "ssd", "transport": "usb"}


@pytest.fixture
def env(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


@pytest.fixture
def empty(fresh_db):
    with f.migrated(fresh_db) as admin:
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def _put(client, name, body, token=RW):
    return client.put(f"/v1/hosts/{name}/facts", json=body, headers=bearer(token))


def _host(client, name):
    r = client.get(f"/v1/hosts/{name}", headers=bearer(RO))
    assert r.status_code == 200, r.text
    return r.json()


def _export(client) -> dict:
    r = client.get("/v1/export", headers=bearer(RO))
    assert r.status_code == 200
    return r.json()


def _notes_disks():
    src = dict.fromkeys(("model", "size_bytes", "kind", "rotational"), NOTES)
    return [{**HDD, "sources": src}, {**HDD, "sources": src}, {**SSD, "sources": dict.fromkeys(SSD, NOTES)}]


# ---------------------------------------------------------------- export + facts route


def test_every_exported_host_has_a_disk_list(env):
    client, _admin = env
    doc = _export(client)
    assert doc["format"] == "msm-snapshot/2"  # additive list, the format stays
    assert all(h["disks"] == [] for h in doc["hosts"])


def test_put_facts_replaces_the_disks_with_their_sources(env):
    client, admin = env
    r = _put(client, GAMMA, {"disks": _notes_disks()})
    assert r.status_code == 200, r.text
    disks = r.json()["disks"]
    assert [d["ord"] for d in disks] == [0, 1, 2]
    assert disks[0] == {**HDD, "ord": 0, "attributes": {}, "sources": dict.fromkeys(HDD, NOTES)}
    assert disks[2]["transport"] == "usb" and "rotational" not in disks[2]  # null columns are omitted
    assert _host(client, GAMMA)["disks"] == disks
    # a second PUT replaces the list; a value without a client source gets the api stamp
    r = _put(client, GAMMA, {"disks": [{"name": "nvme0n1", "size_bytes": 512_110_190_592, "kind": "nvme"}]})
    assert r.status_code == 200, r.text
    (only,) = r.json()["disks"]
    assert only["name"] == "nvme0n1" and only["sources"]["size_bytes"]["kind"] == "api"
    assert admin.execute("SELECT count(*) FROM disk").fetchone()[0] == 1
    assert _put(client, GAMMA, {"disks": []}).json()["disks"] == []


def test_disks_and_storage_go_in_one_transaction(env):
    client, admin = env
    bad = {"storage": [{"mount": "/srv", "size_bytes": 5}], "disks": [{"kind": "floppy"}]}
    assert _put(client, GAMMA, bad).status_code == 422
    assert admin.execute("SELECT count(*) FROM storage_volume WHERE mount = '/srv'").fetchone()[0] == 0


@pytest.mark.parametrize(
    "disks",
    [
        {"model": "x"},  # not a list
        [{"serial": "x"}],  # unknown key
        [{"kind": "floppy"}],
        [{"kind": "SSD"}],
        [{"size_bytes": 0}],
        [{"size_bytes": -1}],
        [{"size_bytes": True}],
        [{"size_bytes": "500"}],
        [{"rotational": "yes"}],
        [{"rotational": 1}],
        [{"transport": 5}],
        [{"model": "a\nb"}],
        [{"name": "sda"}, {"name": "sda"}],  # one device name twice
        [{}],  # P2-D8 rework R6: a disk row without any value
        [{"name": None, "size_bytes": None}],
        [{"sources": {}}],
        [{"model": "x", "sources": {"name": NOTES}}],  # a source without a value
        ["sda"],
    ],
)
def test_bad_disk_bodies_are_422_and_write_nothing(env, disks):
    client, admin = env
    r = _put(client, GAMMA, {"disks": disks})
    assert r.status_code == 422, r.text
    assert r.json()["error"] == "invalid-facts"
    assert admin.execute("SELECT count(*) FROM disk").fetchone()[0] == 0


def test_a_secret_shaped_disk_model_is_refused(env):
    client, _admin = env
    r = _put(client, GAMMA, {"disks": [{"model": "ghp_" + "A1b2C3d4E5" * 4}]})
    assert r.status_code == 422 and "ghp_" not in r.text


def test_unknown_fact_keys_are_still_refused(env):
    client, _admin = env
    assert _put(client, GAMMA, {"disk": []}).status_code == 422


def test_the_ro_token_cannot_write_disks(env):
    client, _admin = env
    assert _put(client, GAMMA, {"disks": []}, token=RO).status_code == 403


# ---------------------------------------------------------------- snapshot contract


def _doc_with_disks(disks: list) -> dict:
    doc = copy.deepcopy(EXPECTED)
    next(h for h in doc["hosts"] if h["name"] == GAMMA)["disks"] = disks
    return doc


def test_normalize_fills_an_empty_disk_list():
    doc = snapshot.normalize({"hosts": [{"name": GAMMA}]})
    assert doc["hosts"][0]["disks"] == []
    doc = snapshot.normalize(_doc_with_disks([{"name": "sda"}]))
    assert next(h for h in doc["hosts"] if h["name"] == GAMMA)["disks"] == [
        {"name": "sda", "attributes": {}, "sources": {}}
    ]


def test_valid_disks_pass_validation():
    assert snapshot.validate(snapshot.normalize(_doc_with_disks(_notes_disks()))) == []


@pytest.mark.parametrize(
    ("disk", "kind"),
    [
        ({"serial": "x"}, "unknown_key"),
        ({"kind": "floppy"}, "enum"),
        ({"size_bytes": 0}, "structure"),
        ({"size_bytes": True}, "structure"),
        ({"size_bytes": "5"}, "structure"),
        ({"rotational": "no"}, "structure"),
        ({"ord": "1"}, "structure"),
        ({"model": "a\nb"}, "text"),
        ({"sources": {"model": {"kind": "rumour", "ref": "x"}}}, "enum"),
    ],
)
def test_bad_disks_are_snapshot_issues(disk, kind):
    issues = snapshot.validate(snapshot.normalize(_doc_with_disks([disk])))
    assert any(i.kind == kind and ".disks[0]" in i.path for i in issues), issues


# ---------------------------------------------------------------- import / export / diff


def test_a_device_name_twice_is_a_snapshot_issue():
    issues = snapshot.validate(snapshot.normalize(_doc_with_disks([{"name": "sda"}, {"name": "sda"}])))
    assert [i.kind for i in issues if ".disks[1].name" in i.path] == ["duplicate"]


def test_import_export_round_trip_carries_disks(empty):
    client, admin = empty
    doc = _doc_with_disks([{**d, "ord": i, "attributes": {}} for i, d in enumerate(_notes_disks())])
    r = client.post("/v1/import/initial", json=doc, headers=bearer(RW))
    assert r.status_code == 200, r.text
    assert snapshot.normalize(_export(client)) == expected_with_catalogue(admin, doc)
    assert admin.execute("SELECT count(*) FROM disk").fetchone()[0] == 3


def test_diff_reports_disk_drift(env):
    client, _admin = env
    assert _put(client, GAMMA, {"disks": _notes_disks()}).status_code == 200
    r = client.post("/v1/import/diff", json=EXPECTED, headers=bearer(RW))
    assert r.status_code == 200
    drift = {(d["path"], d["change"]) for d in r.json()["drift"]}
    assert (f"$.hosts[{GAMMA}].disks[0]", "removed") in drift
    assert len([p for p, _c in drift if ".disks[" in p]) == 3


# ---------------------------------------------------------------- delete, rename, mentions


def test_force_delete_counts_and_removes_the_disks(env):
    client, admin = env
    assert _put(client, DELTA, {"disks": [{"name": "sda", **SSD}]}).status_code == 200
    r = client.delete(f"/v1/hosts/{DELTA}?force=true", headers=bearer(RW))
    assert r.status_code == 200, r.text
    assert r.json()["counts"]["disk"] == 1
    assert admin.execute("SELECT count(*) FROM disk").fetchone()[0] == 0


def test_a_disk_model_naming_a_host_is_a_mention_and_a_rename_followup(env):
    client, _admin = env
    body = {"disks": [{"name": "sdb", "model": f"spare of {DELTA}", "kind": "hdd"}]}
    assert _put(client, GAMMA, body).status_code == 200
    found = client.get("/v1/mentions", params={"term": DELTA}, headers=bearer(RW)).json()
    assert any(m["table"] == "disk" and m["field"] == "model" and m["kind"] == "free_text" for m in found), (
        found
    )
    r = client.post(
        f"/v1/hosts/{DELTA}/rename",
        json={"new_name": "mr-omega-server", "secret_refs": "keep"},
        headers=bearer(RW),
    )
    assert r.status_code == 200, r.text
    assert any(x.get("table") == "disk" and x.get("field") == "model" for x in r.json()["followups"])


def test_a_host_deleted_between_resolve_and_lock_is_404(env, monkeypatch):
    """REL-3 (issue #14 audit): the row lock finds no host (deleted after resolve) -> 404, not 500."""
    from msm_api import mentions

    client, _admin = env
    before = _export(client)
    monkeypatch.setattr(mentions, "resolve", lambda conn, term: (987654321, term))
    r = _put(client, GAMMA, {"disks": []})
    assert (r.status_code, r.json()["error"]) == (404, "host-not-found")
    assert _export(client) == before


def _deep(levels: int) -> dict:
    node: dict = {"model": "x"}
    for _ in range(levels):
        node = {"k": node}
    return node


FACTS_TOO_BIG = {
    "items": ({"storage": [{}] * 10_001}, "more than 10000 keys and list items"),
    "depth": ({"hardware": _deep(20)}, "nested deeper than 16 levels"),
    "string": ({"hardware": {"model": "x" * 70_000}}, "a string longer than 65536 characters"),
    "key": ({"os": {"k" * 2000: "x"}}, "a key longer than 1024 characters"),
}


@pytest.mark.parametrize("case", list(FACTS_TOO_BIG))
def test_put_facts_applies_the_shape_limits_to_the_whole_body_first(env, monkeypatch, case):
    """I14:r15: PUT .../facts checks the host routes' shape limits (hosts.LIMITS) on the WHOLE body before
    any part is validated or the database is touched - not only on the `interfaces` sub-body. Counted, not
    timed: no database connection is opened and no part is checked."""
    from msm_api.routes import host_facts

    client, admin = env
    calls = {"db": 0, "part": 0}
    real_db, real_part = host_facts._db, host_facts._part

    def counting_db(request):
        calls["db"] += 1
        return real_db(request)

    def counting_part(*args, **kwargs):
        calls["part"] += 1
        return real_part(*args, **kwargs)

    monkeypatch.setattr(host_facts, "_db", counting_db)
    monkeypatch.setattr(host_facts, "_part", counting_part)
    before = _host(client, GAMMA)
    body, reason = FACTS_TOO_BIG[case]
    r = _put(client, GAMMA, body)
    assert r.status_code == 422, r.text[:300]
    assert r.json() == {
        "error": "invalid-facts",
        "issues": [{"path": "$", "kind": "structure", "reason": reason}],
    }
    assert calls == {"db": 0, "part": 0}
    assert _host(client, GAMMA) == before
