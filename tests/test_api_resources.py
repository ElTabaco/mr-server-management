"""T15: /v1 other resources (plan 1.6 Other resources, a1, a2, c3-a1) - groups, services, entity
types, doc links, events, lock exceptions (lanes recomputed by msm_inventory.lanes), settings (lock.*
read-only, migration.switched only false -> true), artifact texts (fixed slots, slot grammar) and
POST /v1/migration/unswitch. msm_app role."""

import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, RW, bearer, make_client

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}


@pytest.fixture
def env(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def _get(client, path, token=RO):
    return client.get(f"/v1{path}", headers=bearer(token))


def _post(client, path, body, token=RW):
    return client.post(f"/v1{path}", json=body, headers=bearer(token))


def _put(client, path, body, token=RW):
    return client.put(f"/v1{path}", json=body, headers=bearer(token))


def _delete(client, path, token=RW):
    return client.delete(f"/v1{path}", headers=bearer(token))


def _switched(admin) -> bool:
    return admin.execute("SELECT value FROM setting WHERE key = 'migration.switched'").fetchone()[0]


# ---------------------------------------------------------------- groups


def test_groups_crud_and_404(env):
    client, admin = env
    names = [g["name"] for g in _get(client, "/groups").json()]
    assert names == [g["name"] for g in EXPECTED["groups"]]
    assert _get(client, "/groups/media").json() == next(g for g in EXPECTED["groups"] if g["name"] == "media")
    assert _get(client, "/groups/no-such-group").status_code == 404
    r = _post(
        client, "/groups", {"name": "omega", "description": "Example omega group", "ssh_comment": ["# omega"]}
    )
    assert r.status_code == 201, r.text
    created = r.json()
    assert created["sort_order"] == max(g["sort_order"] for g in EXPECTED["groups"]) + 10
    assert created["ssh_comment"] == ["# omega"] and created["vault"] is None
    r = _put(client, "/groups/omega", {"description": "changed", "usage_rule": "tests only", "sort_order": 5})
    assert r.status_code == 200, r.text
    assert (r.json()["description"], r.json()["usage_rule"], r.json()["sort_order"]) == (
        "changed",
        "tests only",
        5,
    )
    assert r.json()["ssh_comment"] == []  # PUT replaces every writable field
    assert _put(client, "/groups/no-such-group", {"description": "x"}).status_code == 404
    assert _post(client, "/groups", {"name": "omega"}).status_code == 409
    assert _delete(client, "/groups/omega").status_code == 204
    assert _get(client, "/groups/omega").status_code == 404
    assert _delete(client, "/groups/omega").status_code == 404


def test_group_refusals(env):
    client, _ = env
    r = _post(client, "/groups", {"name": "omega", "ssh_comment": ["no hash"]})
    assert r.status_code == 422 and r.json()["error"] == "invalid-group"
    assert _post(client, "/groups", {"name": "Bad Name"}).status_code == 422
    assert _post(client, "/groups", {"name": "omega", "unknown": 1}).status_code == 422
    r = _delete(client, "/groups/media")  # hosts still in it
    assert r.status_code == 409 and r.json()["error"] == "group-in-use"
    assert _post(client, "/groups", {"name": "omega"}, token=RO).status_code == 403


# ---------------------------------------------------------------- entity types


def test_entity_types_crud_and_404(env):
    client, _ = env
    assert "server" in [t["name"] for t in _get(client, "/entity-types").json()]
    assert _get(client, "/entity-types/no-such-type").status_code == 404
    body = {
        "name": "omega-box",
        "applies_to": "host",
        "description": "Example box",
        "required_facts": ["os.kernel"],
    }
    r = _post(client, "/entity-types", body)
    assert r.status_code == 201, r.text
    assert r.json()["required_facts"] == ["os.kernel"]
    assert _post(client, "/entity-types", body).status_code == 409
    r = _put(client, "/entity-types/omega-box", {"applies_to": "host", "description": "changed"})
    assert r.status_code == 200 and r.json()["description"] == "changed" and r.json()["required_facts"] == []
    assert _put(client, "/entity-types/no-such-type", {"applies_to": "host"}).status_code == 404
    assert _post(client, "/entity-types", {"name": "x-box", "applies_to": "planet"}).status_code == 422
    assert _delete(client, "/entity-types/server").json()["error"] == "entity-type-in-use"
    assert _delete(client, "/entity-types/omega-box").status_code == 204
    assert _delete(client, "/entity-types/omega-box").status_code == 404


# ---------------------------------------------------------------- services


def test_services_crud_with_source_stamping_and_404(env):
    client, _ = env
    assert [s["name"] for s in _get(client, "/services").json()] == ["mr-beta-server-llm-endpoint"]
    assert _get(client, "/services/no-such-service").status_code == 404
    body = {
        "name": "omega-api",
        "kind": "http-endpoint",
        "host": "mr-delta",
        "port": 8081,
        "protocol": "http",
    }
    r = _post(client, "/services", body)
    assert r.status_code == 201, r.text
    svc = r.json()
    assert svc["host"] == "mr-delta-server"  # an alias resolves to the host name
    assert {k: s["kind"] for k, s in svc["sources"].items()} == {"port": "api", "protocol": "api"}
    assert svc["sources"]["port"]["ref"].startswith("api:POST /v1/services:")
    client_src = {"kind": "owner", "ref": "owner:note-1", "at": "2026-02-01T00:00:00Z"}
    r = _put(
        client,
        "/services/omega-api",
        {
            "kind": "http-endpoint",
            "host": None,
            "port": 8081,
            "status": "active",
            "sources": {"status": client_src},
        },
    )
    assert r.status_code == 200, r.text
    svc = r.json()
    assert svc["host"] is None and svc["protocol"] is None
    assert svc["sources"]["status"] == client_src and set(svc["sources"]) == {"port", "status"}
    assert _put(client, "/services/no-such-service", {"kind": "http-endpoint"}).status_code == 404
    assert _post(client, "/services", {**body, "name": "omega-x", "host": "mr-omega-nas"}).status_code == 422
    assert _post(client, "/services", {**body, "name": "omega-y", "kind": "server"}).status_code == 422
    assert _post(client, "/services", {**body, "name": "omega-z", "lb_ip": "not-an-ip"}).status_code == 422
    assert _post(client, "/services", body).status_code == 409
    assert _delete(client, "/services/omega-api").status_code == 204
    assert _delete(client, "/services/omega-api").status_code == 404


# ---------------------------------------------------------------- doc links


def test_doc_links_crud_and_404(env):
    client, _ = env
    host_links = _get(client, "/doc-links?host=mr-alpha").json()
    assert [(x["host"], x["kind"]) for x in host_links] == [("mr-alpha-server", "vault")]
    r = _post(client, "/doc-links", {"group": "media", "kind": "vault", "target": "Server-Groups.md#media"})
    assert r.status_code == 201, r.text
    link = r.json()
    assert (link["group"], link["host"], link["title"]) == ("media", None, None)
    assert _get(client, f"/doc-links/{link['id']}").json() == link
    assert [x["id"] for x in _get(client, "/doc-links?group=media").json()] == [link["id"]]
    r = _put(
        client, f"/doc-links/{link['id']}", {"group": "media", "kind": "wiki", "target": "x", "title": "T"}
    )
    assert r.status_code == 200 and (r.json()["kind"], r.json()["title"]) == ("wiki", "T")
    both = {"host": "mr-alpha-server", "group": "media", "kind": "vault", "target": "x"}
    assert _post(client, "/doc-links", both).status_code == 422
    assert _post(client, "/doc-links", {"kind": "vault", "target": "x"}).status_code == 422
    assert (
        _post(client, "/doc-links", {"host": "mr-omega-nas", "kind": "vault", "target": "x"}).status_code
        == 422
    )
    assert _get(client, "/doc-links/999999").status_code == 404
    assert (
        _put(client, "/doc-links/999999", {"group": "media", "kind": "k", "target": "t"}).status_code == 404
    )
    assert _delete(client, f"/doc-links/{link['id']}").status_code == 204
    assert _delete(client, f"/doc-links/{link['id']}").status_code == 404


# ---------------------------------------------------------------- events


def test_events_post_get_delete_and_404(env):
    client, _ = env
    body = {"host": "mr-eta", "kind": "maintenance", "action": "disk-swap", "detail": {"note": "example"}}
    r = _post(client, "/events", body)
    assert r.status_code == 201, r.text
    ev = r.json()
    assert (ev["host"], ev["kind"], ev["detail"]) == ("mr-eta-device", "maintenance", {"note": "example"})
    assert _get(client, f"/events/{ev['id']}").json() == ev
    assert [e["id"] for e in _get(client, "/events?host=mr-eta-device").json()] == [ev["id"]]
    assert len(_get(client, "/events?kind=llm-history").json()) == 3
    hostless = _post(client, "/events", {"kind": "note", "detail": {}})
    assert hostless.status_code == 201 and hostless.json()["host"] is None
    assert _post(client, "/events", {"kind": "migration", "action": "unswitch"}).status_code == 422
    assert _post(client, "/events", {"kind": "x", "host": "mr-omega-nas"}).status_code == 422
    assert _post(client, "/events", {"kind": "x\ny"}).status_code == 422
    assert _get(client, "/events/999999").status_code == 404
    assert _delete(client, f"/events/{ev['id']}").status_code == 204
    assert _delete(client, f"/events/{ev['id']}").status_code == 404


@pytest.mark.parametrize("kind", ["llm-authorization", "rename", "migration", "llm-history"])
def test_reserved_event_kinds_cannot_be_posted_or_deleted(env, kind):
    """B8 rework: llm-authorization (T17) and rename (B8-D1 former names) rows come from their endpoints."""
    import factories as f

    client, admin = env
    r = _post(client, "/events", {"kind": kind, "action": "x"})
    assert r.status_code == 422 and r.json()["error"] == "reserved-kind"
    eid = f.event(admin, None, kind=kind, action="x")
    r = _delete(client, f"/events/{eid}")
    assert r.status_code == 409 and r.json()["error"] == "reserved-kind"
    assert admin.execute("SELECT count(*) FROM event WHERE id = %s", (eid,)).fetchone()[0] == 1


# ---------------------------------------------------------------- lock exceptions


def test_exceptions_create_update_recompute_lanes_and_404(env):
    client, admin = env
    assert [e["id"] for e in _get(client, "/exceptions").json()] == [
        e["id"] for e in EXPECTED["lock_exceptions"]
    ]
    assert _get(client, "/exceptions/no-such-exception").status_code == 404
    general = _get(client, "/exceptions/example-general").json()
    assert general["lanes"] == []
    r = _put(
        client,
        "/exceptions/example-general",
        {
            "fields": {
                "purpose": "example general exception",
                "host": "mr-alpha",
                "url": "https://example.invalid/",
            }
        },
    )
    assert r.status_code == 200, r.text
    exc = r.json()
    assert exc["field_order"] == ["purpose", "host", "url"]
    assert exc["lanes"] == [{"lane": "main", "host": "mr-alpha-server", "keys": ["purpose", "host", "url"]}]
    stored = admin.execute(
        "SELECT l.lane, h.name FROM lock_exception_lane l JOIN host h ON h.id = l.host_id"
        " WHERE l.exception_id = 'example-general'"
    ).fetchall()
    assert stored == [("main", "mr-alpha-server")]
    r = _post(
        client,
        "/exceptions",
        {"id": "omega-review", "fields": {"a_for_review": "mr-beta", "a_url": "http://192.0.2.20/"}},
    )
    assert r.status_code == 201, r.text
    assert r.json()["lanes"] == [{"lane": "a", "host": "mr-beta-server", "keys": ["a_for_review", "a_url"]}]
    assert r.json()["sort_order"] == 40
    assert _post(client, "/exceptions", {"id": "omega-review", "fields": {}}).status_code == 409
    assert _put(client, "/exceptions/no-such-exception", {"fields": {}}).status_code == 404
    bad = {"id": "omega-bad", "fields": {"purpose": "a #b"}}
    assert _post(client, "/exceptions", bad).status_code == 422
    order = {"id": "omega-ord", "fields": {"a": "x"}, "field_order": ["b"]}
    assert _post(client, "/exceptions", order).status_code == 422


# ---------------------------------------------------------------- settings


def test_settings_lock_read_only_and_switched_one_way(env):
    client, admin = env
    settings = _get(client, "/settings").json()
    assert settings["lock.default_state"] == "LOCKED" and settings["migration.switched"] is False
    assert _get(client, "/settings/lock.version").json() == {"key": "lock.version", "value": 1}
    assert _get(client, "/settings/no.such").status_code == 404
    r = _put(client, "/settings/lock.default_state", {"value": "LOCKED"})
    assert r.status_code == 422 and r.json()["error"] == "read-only-setting"
    assert _put(client, "/settings/migration.other", {"value": 1}).status_code == 422
    assert _put(client, "/settings/migration.switched", {"value": "yes"}).status_code == 422
    r = _put(client, "/settings/migration.switched", {"value": True})
    assert r.status_code == 200 and r.json() == {"key": "migration.switched", "value": True}
    assert _switched(admin) is True
    assert _put(client, "/settings/migration.switched", {"value": True}).status_code == 200  # unchanged
    r = _put(client, "/settings/migration.switched", {"value": False})
    assert r.status_code == 422 and r.json()["error"] == "use-unswitch"
    assert _switched(admin) is True
    assert _put(client, "/settings/report.page_size", {"value": 50}).json()["value"] == 50
    assert _put(client, "/settings/Bad Key", {"value": 1}).status_code == 422


def test_secret_shaped_values_are_refused_without_echo(env):
    client, _ = env
    token = "ghp_" + "Ab1" * 12  # vendor token shape, built at run time
    cases = [
        ("/groups", {"name": "omega", "description": token}),
        ("/events", {"kind": "note", "detail": {"note": token}}),
        ("/exceptions", {"id": "omega-x", "fields": {"purpose": token}}),
    ]
    for path, body in cases:
        r = _post(client, path, body)
        assert r.status_code == 422 and token not in r.text, path
    r = _put(client, "/settings/report.note", {"value": {"text": token}})
    assert r.status_code == 422 and token not in r.text
    r = _post(client, "/migration/unswitch", {"authorization": token})
    assert r.status_code == 422 and token not in r.text


# ---------------------------------------------------------------- artifact texts


def test_artifact_texts_fixed_slots_and_grammar(env):
    client, _ = env
    slots = {(t["artifact"], t["slot"]) for t in _get(client, "/artifact-texts").json()}
    assert ("ssh_config", "defaults") in slots
    assert (
        _get(client, "/artifact-texts/ssh_config.header").json()["body"].startswith("# Synthetic SSH config")
    )
    assert _get(client, "/artifact-texts/ssh_config.guard").status_code == 404
    r = _put(client, "/artifact-texts/ssh_config.header", {"body": "# new header\n# second line"})
    assert r.status_code == 200 and r.json()["body"] == "# new header\n# second line"
    r = _put(client, "/artifact-texts/ssh_config.guard", {"body": "# guard"})
    assert r.status_code == 422 and r.json()["error"] == "unknown-slot"
    assert _put(client, "/artifact-texts/ssh_config.header", {"body": "Host evil"}).status_code == 422
    proxy = "Host *\n    ProxyCommand nc %h 22"
    r = _put(client, "/artifact-texts/ssh_config.defaults", {"body": proxy})
    assert r.status_code == 422 and r.json()["error"] == "invalid-artifact-text"
    two = "Host *\n    User svcuser\nHost *\n    User other"
    assert _put(client, "/artifact-texts/ssh_config.defaults", {"body": two}).status_code == 422
    ok = "Host *\n    User svcuser\n    ConnectTimeout 5"
    assert _put(client, "/artifact-texts/ssh_config.defaults", {"body": ok}).json()["body"] == ok
    assert _put(client, "/artifact-texts/llm_registry.header", {"body": ""}).json()["body"] == ""


# ---------------------------------------------------------------- unswitch (c3-a1)


def test_unswitch_true_to_false_with_event_then_noop_then_replace_import(env):
    client, admin = env
    r = _post(client, "/migration/unswitch", {"authorization": "  "})
    assert r.status_code == 422
    assert _post(client, "/migration/unswitch", {}).status_code == 422
    assert _post(client, "/migration/unswitch", {"authorization": "owner ok"}, token=RO).status_code == 403
    assert _put(client, "/settings/migration.switched", {"value": True}).status_code == 200
    assert _post(client, "/import/initial?replace=true", EXPECTED).status_code == 409  # switched
    text = "owner: unswitch for the G14 retry, 2026-12-08"
    r = _post(client, "/migration/unswitch", {"authorization": text})
    assert r.status_code == 200 and r.json() == {"switched": False, "changed": True}
    assert _switched(admin) is False
    rows = admin.execute(
        "SELECT host_id, action, detail FROM event WHERE kind = 'migration' AND action = 'unswitch'"
    ).fetchall()
    assert rows == [(None, "unswitch", {"authorization": text})]
    r = _post(client, "/migration/unswitch", {"authorization": "again"})
    assert r.status_code == 200 and r.json() == {"switched": False, "changed": False}
    assert admin.execute("SELECT count(*) FROM event WHERE kind = 'migration'").fetchone()[0] == 1
    # the only true -> false path: PUT on the setting is still refused after a new switch
    assert _put(client, "/settings/migration.switched", {"value": True}).status_code == 200
    assert _put(client, "/settings/migration.switched", {"value": False}).status_code == 422
    assert _post(client, "/migration/unswitch", {"authorization": text}).json()["changed"] is True
    r = _post(client, "/import/initial?replace=true", EXPECTED)
    assert r.status_code == 200, r.text
    assert r.json()["replaced"] is True
    unswitch_rows = admin.execute("SELECT count(*) FROM event WHERE action = 'unswitch'").fetchone()[0]
    assert unswitch_rows == 2  # host-less migration events survive the replace
