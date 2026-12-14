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
EXC_AUTH = "Owner: Ausnahme ok ✓ (2026-12-08)"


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


SEC4_ACTIVE = [
    ("heading", "## media <img src=x onerror=alert(1)>", "$.vault.heading"),
    ("heading", "## [x](javascript&colon;alert(1))", "$.vault.heading"),
    ("intro", "<img src=x onerror=alert(1)>", "$.vault.intro[1]"),
    ("intro", "![t](http://evil.example/p.png)", "$.vault.intro[1]"),
    ("intro", "see [x](obsidian&colon;//open?vault=v)", "$.vault.intro[1]"),
    ("columns", "<b>Host</b>", "$.vault.columns[1]"),
    ("columns", "[IP](JavaScript:alert(1))", "$.vault.columns[1]"),
    # I14 cycle 6: the allow-list also covers heading and columns (review I14:r25)
    ("heading", "## omega [a]: javascript:alert(1)", "$.vault.heading"),
    ("heading", "## omega `x`", "$.vault.heading"),
    ("columns", "[a]: javascript:alert(1)", "$.vault.columns[1]"),
    ("columns", 'IP{: href="javascript:alert(1)" }', "$.vault.columns[1]"),
    ("columns", "[IP](#media)", "$.vault.columns[1]"),
    # audit SEC-5 / I14:r26: the scheme letters are ASCII (no U+017F for 's', no U+0131 / U+0130 for 'i')
    ("heading", "## omega [x](http\u017f://example.org/a)", "$.vault.heading"),
    ("intro", "see [x](http\u017f://example.org/a)", "$.vault.intro[1]"),
    ("columns", "[x](http\u017f://example.org/a)", "$.vault.columns[1]"),
    ("heading", "## omega [x](ma\u0131lto:a@b.c)", "$.vault.heading"),
    ("intro", "see [x](ma\u0131lto:a@b.c)", "$.vault.intro[1]"),
    ("columns", "[x](ma\u0131lto:a@b.c)", "$.vault.columns[1]"),
    ("heading", "## omega [x](MA\u0130LTO:a@b.c)", "$.vault.heading"),
    ("intro", "see [x](MA\u0130LTO:a@b.c)", "$.vault.intro[1]"),
    ("columns", "[x](MA\u0130LTO:a@b.c)", "$.vault.columns[1]"),
    # audit OBS-1: a numeric reference without its ';'
    ("heading", "## omega &#106", "$.vault.heading"),
    ("intro", "see a &#x202e b", "$.vault.intro[1]"),
    ("columns", "IP&#58", "$.vault.columns[1]"),
]


def _vault_body(where: str, value: str) -> dict:
    vault = {"heading": "## omega", "intro": ["Example omega nodes."], "columns": ["Host", "IP"]}
    if where == "heading":
        vault["heading"] = value
    else:
        vault[where] = [vault[where][0], value]
    return {"vault": vault}


@pytest.mark.parametrize(("where", "value", "path"), SEC4_ACTIVE)
def test_sec4_group_vault_text_written_through_the_api_is_plain_text_and_links(env, where, value, path):
    """SEC-4: the group vault heading / intro / columns render into the owner's Server-Groups.md; through
    the group routes they follow the vault-cell rule (plain text and links, link targets judged after
    decoding). Nothing is written and the value is not echoed."""
    client, _ = env
    before = _get(client, "/groups").json()
    r = _post(client, "/groups", {"name": "omega", **_vault_body(where, value)})
    assert r.status_code == 422 and r.json()["error"] == "invalid-group", r.text
    assert [i["path"] for i in r.json()["issues"]] == [path] and value not in r.text
    r = _put(client, "/groups/media", _vault_body(where, value))
    assert r.status_code == 422 and r.json()["error"] == "invalid-group", r.text
    assert value not in r.text
    assert _get(client, "/groups").json() == before


SEC4_MULTI_LINE_INTRO = [
    # I14:r18 / audit SEC-4 (cycle 4): intro lines render as one paragraph of the owner's note. I14 cycle 6:
    # every line is judged by the allow-list, so each line that is not plain text and exact links is named.
    (["[x]: javascript:alert(1)", "Example omega nodes, see [x]."], ["$.vault.intro[0]", "$.vault.intro[1]"]),
    (["[x]: obsidian&colon;//open?vault=v", "Example omega nodes."], ["$.vault.intro[0]"]),
    (
        ["Example omega nodes.", "[a]:", "javascript:alert(1)", "See [docs][a]."],
        ["$.vault.intro[1]", "$.vault.intro[3]"],
    ),
    (["Example omega nodes.", "> [a]: obsidian://open?vault=v"], ["$.vault.intro[1]"]),
    (["Example omega nodes, see [x](", "javascript:alert(1))"], ["$.vault.intro[0]"]),
    (["[omega", "nodes]: javascript:alert(1)", "See omega nodes."], ["$.vault.intro[0]", "$.vault.intro[1]"]),
    # audit cycle 5 SEC-4 / review r23: a definition behind a 10-digit list marker or a definition-list ':'
    (["1234567890. [a]: javascript:alert(1)", "See omega nodes."], ["$.vault.intro[0]"]),
    (["Example omega nodes", ":   [a]: javascript:alert(1)"], ["$.vault.intro[1]"]),
    (["Example omega nodes", ": [a]: obsidian://open?vault=v"], ["$.vault.intro[1]"]),
    # review r23: an attribute list behind a link or a paragraph (python-markdown attr_list)
    (['see [x](https://example.org){: href="javascript:alert(1)" }'], ["$.vault.intro[0]"]),
    (["Example omega nodes {: onclick=alert(1)}"], ["$.vault.intro[0]"]),
    # audit cycle 5 SEC-3: a code span in front of or inside the scheme
    (["Omega nodes.", "See [docs](` `javascript:alert(1))."], ["$.vault.intro[1]"]),
]


@pytest.mark.parametrize(("intro", "paths"), SEC4_MULTI_LINE_INTRO)
def test_sec4_group_intro_lines_are_judged_as_one_text(env, intro, paths):
    """I14:r18 / I14 cycle 6: every intro line is plain text and exact http(s) / mailto links - no link
    reference definition (document-wide), no link that continues on the next line, no attribute list or code
    span. Nothing is written and no value is echoed."""
    client, _ = env
    before = _get(client, "/groups").json()
    vault = {"heading": "## omega", "intro": intro, "columns": ["Host", "IP"]}
    for r in (
        _post(client, "/groups", {"name": "omega", "vault": vault}),
        _put(client, "/groups/media", {"vault": vault}),
    ):
        assert r.status_code == 422 and r.json()["error"] == "invalid-group", r.text
        assert [i["path"] for i in r.json()["issues"]] == paths
        assert "javascript" not in r.text and "obsidian" not in r.text and "onclick" not in r.text
        assert all("[text](https://...)" in i["reason"] for i in r.json()["issues"])
    assert _get(client, "/groups").json() == before


def test_sec4_group_vault_plain_text_and_links_are_written(env):
    client, _ = env
    vault = {
        "heading": "## omega [docs](HTTPS://example.org/omega)",
        "intro": [
            "Example omega nodes, RAM > 16 GB, R&D, A & B.",
            "See [notes](https://example.org/notes?a=1&b=2) or [mail](mailto:owner@example.org).",
        ],
        "columns": ["Host", "IP", "Role/Status"],
    }
    r = _post(client, "/groups", {"name": "omega", "vault": vault})
    assert r.status_code == 201, r.text
    assert r.json()["vault"] == vault


# I14 cycle 6: imports keep the old rule, so a live group can hold vault text outside the allow-list. PUT
# /v1/groups/{name} judges only what it changes: a heading or column equal to the stored one at its position
# and an intro equal to the stored intro are taken unchanged.
STORED_VAULT = {
    "heading": "## media `owner`",
    "intro": ["Owner text with `code`.", "a < b"],
    "columns": ["Host", "IP", "Access `ssh`", "Role/Status"],
}
WRITABLE = ("description", "usage_rule", "hard_restriction", "ssh_comment", "ssh_blank_after_comment")


def _store_vault(admin, name: str, vault: dict) -> None:
    admin.execute(
        "UPDATE host_group SET vault_heading = %s, vault_intro = %s, vault_columns = %s WHERE name = %s",
        (vault["heading"], vault["intro"], vault["columns"], name),
    )


def _put_body(client, name: str, **vault) -> dict:
    group = _get(client, f"/groups/{name}").json()
    body = {k: group[k] for k in WRITABLE}
    body["vault"] = {**group["vault"], **vault}
    return body


def test_put_group_takes_a_live_group_back_unchanged(env):
    client, admin = env
    _store_vault(admin, "media", STORED_VAULT)
    body = _put_body(client, "media")
    body["description"] = "changed"
    r = _put(client, "/groups/media", body)
    assert r.status_code == 200, r.text
    assert r.json()["vault"] == STORED_VAULT and r.json()["description"] == "changed"


@pytest.mark.parametrize(
    "vault",
    [
        {"heading": "## media [docs](https://example.org/media)"},
        {"columns": ["Host", "IP", "Access `ssh`", "Status"]},
        {"columns": ["Host", "IP", "Access `ssh`", "Role/Status", "User"]},
        {"intro": ["Example media devices.", "See [docs](https://example.org/media)."]},
    ],
)
def test_put_group_judges_only_changed_vault_text(env, vault):
    """A changed heading, a new column next to stored ones and an intro of new lines are judged and pass;
    the stored lines kept at their place are not judged."""
    client, admin = env
    _store_vault(admin, "media", STORED_VAULT)
    r = _put(client, "/groups/media", _put_body(client, "media", **vault))
    assert r.status_code == 200, r.text
    assert r.json()["vault"] == {**STORED_VAULT, **vault}


@pytest.mark.parametrize(
    ("vault", "paths"),
    [
        ({"heading": "## media `changed`"}, ["$.vault.heading"]),
        ({"columns": ["Host", "IP", "Access `ssh`", "Role `x`"]}, ["$.vault.columns[3]"]),
        # a stored column moved to another place is judged like a new one
        ({"columns": ["Host", "Access `ssh`", "IP", "Role/Status"]}, ["$.vault.columns[1]"]),
        ({"intro": ["Owner text with `code`.", "a < b", "[a]: javascript:alert(1)"]}, ["$.vault.intro[2]"]),
        # the intro lines render as one paragraph: a changed intro that keeps a stored line outside the
        # allow-list is refused as a whole (a new line could complete what the stored line opens)
        ({"intro": ["Owner text with `code`.", "a < b", "javascript:alert(1))"]}, ["$.vault.intro"]),
        ({"intro": ["Owner text with `code`."]}, ["$.vault.intro"]),
        # positions count: a stored line moved up is judged like a new one
        ({"intro": ["a < b"]}, ["$.vault.intro[0]"]),
    ],
)
def test_put_group_refuses_changed_vault_text_outside_the_allow_list(env, vault, paths):
    client, admin = env
    _store_vault(admin, "media", STORED_VAULT)
    before = _get(client, "/groups/media").json()
    r = _put(client, "/groups/media", _put_body(client, "media", **vault))
    assert r.status_code == 422 and r.json()["error"] == "invalid-group", r.text
    assert [i["path"] for i in r.json()["issues"]] == paths
    assert all("[text](https://...)" in i["reason"] for i in r.json()["issues"])
    assert "javascript" not in r.text and not any(f"`{w}`" in r.text for w in ("changed", "x", "ssh", "code"))
    assert _get(client, "/groups/media").json() == before


def test_post_group_judges_every_vault_line(env):
    """A new group has no stored text: everything is judged."""
    client, _ = env
    r = _post(client, "/groups", {"name": "omega", "vault": STORED_VAULT})
    assert r.status_code == 422, r.text
    assert [i["path"] for i in r.json()["issues"]] == [
        "$.vault.heading",
        "$.vault.intro[0]",
        "$.vault.intro[1]",
        "$.vault.columns[2]",
    ]


def test_put_group_of_another_group_does_not_take_stored_text_over(env):
    """The stored text of one group is no pass for another group."""
    client, admin = env
    _store_vault(admin, "media", STORED_VAULT)
    r = _put(client, "/groups/lab", _put_body(client, "lab", **STORED_VAULT))
    assert r.status_code == 422, r.text


def test_sec4_imports_keep_the_old_group_vault_rule():
    """SEC-4 applies to API writes only: snapshot.validate (the import) keeps accepting owner-written text."""
    from msm_inventory import snapshot

    doc = json.loads(json.dumps(EXPECTED))
    doc["groups"][0]["vault"]["intro"] = ["<b>owner text</b>", "![t](img.png)"]
    assert [i for i in snapshot.validate(snapshot.normalize(doc)) if ".vault" in i.path] == []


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


# SEC-2 / I14:r9 (issue #14 audit, cycle 2): the look-alikes the cycle-2 deny-list let through + controls
LOOK_ALIKE_KINDS = [
    "host\u2236text",  # RATIO
    "host\ua789text",  # MODIFIER LETTER COLON
    "host\u02d0text",  # MODIFIER LETTER TRIANGULAR COLON
    "host\u0589text",  # ARMENIAN FULL STOP
    "host\u05c3text",  # HEBREW PUNCTUATION SOF PASUQ
    "re\u00adname",  # soft hyphen (invisible)
    "rename\u034f",  # combining grapheme joiner
    "rename\ufe0f",  # variation selector
    "re\U000e0020name",  # tag character
    "rename\u3164",  # Hangul filler (blank letter)
    "rename\u2800",  # Braille blank
    "IIm-history",  # capital I for l
    "llm\u2010history",  # hyphen
    "llm\u2011history",  # non-breaking hyphen
    "llm\u2212history",  # minus sign
    "mi\u0261ration",  # Latin script g
    "m\u0131gration",  # dotless i
    "ren\u0251me",  # Latin alpha
    "\u0280ename",  # small capital R
    "re\u0578ame",  # Armenian
    "rename\u0301",  # combining mark
    # controls of the cycle-2 deny-list
    "host\uff1atext",  # fullwidth colon
    "host\ufe55text",  # small colon
    "r\u0435name",  # Cyrillic e
    "Rename",
    "rename ",
    # and the cycle-1 cases
    "Host:Text",
    " host:text",
    "host:text\u00a0",
    "host:other",
    "x:y",
    "MIGRATION",
    "\uff52\uff45\uff4e\uff41\uff4d\uff45",  # fullwidth 'rename'
    "llm-hi\u0455tory",  # Cyrillic dze
]


@pytest.mark.parametrize("kind", LOOK_ALIKE_KINDS)
def test_a_client_kind_outside_the_allow_list_is_refused(env, kind):
    """SEC-2 / I14:r9: a client-posted kind is ASCII lower-case letters, digits, '-' and '_' (first a letter
    or digit, at most 64) - an allow-list instead of chasing look-alikes. Anything else is 422 invalid-kind
    and never reaches the INSERT; the answer does not echo the kind."""
    client, admin = env
    r = _post(client, "/events", {"kind": kind, "action": "vault_row:cell", "detail": {"path": "x"}})
    assert r.status_code == 422 and r.json()["error"] == "invalid-kind", r.text
    assert kind not in r.text
    assert admin.execute("SELECT count(*) FROM event WHERE action = 'vault_row:cell'").fetchone()[0] == 0


@pytest.mark.parametrize(
    "kind", ["k8s:upgrade", "\u00b5s-latency", "-x", "_x", "a" * 65, "Wartung", "\u00c4nderung"]
)
def test_other_kinds_outside_the_allow_list_are_invalid_not_reserved(env, kind):
    """REL-6: the refusal names the rule that fired (invalid-kind), not reserved-kind."""
    client, _ = env
    r = _post(client, "/events", {"kind": kind, "detail": {}})
    assert r.status_code == 422 and r.json()["error"] == "invalid-kind", r.text


@pytest.mark.parametrize(
    "kind",
    ["maintenance", "wartung", "aenderung", "note-2", "renamed", "disk_replace", "k8s-upgrade", "a" * 64],
)
def test_ordinary_event_kinds_are_still_accepted(env, kind):
    client, _ = env
    assert _post(client, "/events", {"kind": kind, "detail": {}}).status_code == 201


@pytest.mark.parametrize("kind", ["Wartung", "\u00c4nderung"])
def test_a_stored_kind_outside_the_allow_list_is_still_readable(env, kind):
    """The allow-list is for POST only: kinds already stored (an import, older data) stay readable."""
    import factories as f

    client, admin = env
    eid = f.event(admin, None, kind=kind, action="x")
    assert _get(client, f"/events/{eid}").json()["kind"] == kind
    listed = client.get("/v1/events", params={"kind": kind}, headers=bearer(RO)).json()
    assert [e["id"] for e in listed] == [eid]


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
            },
            "authorization": EXC_AUTH,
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
        {
            "id": "omega-review",
            "fields": {"a_for_review": "mr-beta", "a_url": "http://192.0.2.20/"},
            "authorization": EXC_AUTH,
        },
    )
    assert r.status_code == 201, r.text
    assert r.json()["lanes"] == [{"lane": "a", "host": "mr-beta-server", "keys": ["a_for_review", "a_url"]}]
    assert r.json()["sort_order"] == 40
    dup = {"id": "omega-review", "fields": {}, "authorization": EXC_AUTH}
    assert _post(client, "/exceptions", dup).status_code == 409
    missing = {"fields": {}, "authorization": EXC_AUTH}
    assert _put(client, "/exceptions/no-such-exception", missing).status_code == 404
    bad = {"id": "omega-bad", "fields": {"purpose": "a #b"}, "authorization": EXC_AUTH}
    assert _post(client, "/exceptions", bad).status_code == 422
    order = {"id": "omega-ord", "fields": {"a": "x"}, "field_order": ["b"], "authorization": EXC_AUTH}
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
        ("/exceptions", {"id": "omega-x", "fields": {"purpose": token}, "authorization": "ok"}),
        ("/exceptions", {"id": "omega-x", "fields": {"purpose": "x"}, "authorization": token}),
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


# ---------------------------------------------------------------- B9 rework: journaled exceptions (B9-D1)


def _journal(admin) -> list:
    return admin.execute(
        "SELECT action, exception_id, by_user, authorization_text, host_id, source, details, key_order,"
        " natural_key FROM lock_audit ORDER BY seq"
    ).fetchall()


def _exc_body(**extra) -> dict:
    return {"id": "omega-lane", "fields": {"purpose": "omega test", "host": "mr-beta"}, **extra}


def test_exception_create_update_delete_write_one_journal_row_each(env):
    """B9-D1: create / update / revoke need a non-blank authorization and write exactly one journal row
    (exception-add / -update / -remove; fixture line format: ts, action, exception_id, by, authorization, then
    the exception fields under `fields`), host_id NULL, source api; the answer carries line + natural_key."""
    from msm_inventory.parsers.lock_audit import natural_key

    client, admin = env
    before = len(_journal(admin))
    r = _post(client, "/exceptions", _exc_body(authorization=EXC_AUTH, by="owner"))
    assert r.status_code == 201, r.text
    body = r.json()
    rows = _journal(admin)
    assert len(rows) == before + 1
    action, exc_id, by, auth, hid, source, details, key_order, nkey = rows[-1]
    assert (action, exc_id, by, auth, hid, source) == (
        "exception-add",
        "omega-lane",
        "owner",
        EXC_AUTH,
        None,
        "api",
    )
    line = body["journal"]["line"]
    assert list(line) == key_order == ["ts", "action", "exception_id", "by", "authorization", "fields"]
    assert line["fields"] == {"purpose": "omega test", "host": "mr-beta"} == details["fields"]
    assert body["journal"]["natural_key"] == nkey == natural_key(line, 1)
    assert body["lanes"] == [{"lane": "main", "host": "mr-beta-server", "keys": ["purpose", "host"]}]

    r = _put(
        client, "/exceptions/omega-lane", {"fields": {"purpose": "omega two"}, "authorization": EXC_AUTH}
    )
    assert r.status_code == 200, r.text
    rows = _journal(admin)
    assert len(rows) == before + 2 and rows[-1][:4] == ("exception-update", "omega-lane", "api", EXC_AUTH)
    assert r.json()["journal"]["line"]["fields"] == {"purpose": "omega two"} and r.json()["lanes"] == []

    r = client.request(
        "DELETE", "/v1/exceptions/omega-lane", json={"authorization": EXC_AUTH}, headers=bearer(RW)
    )
    assert r.status_code == 200, r.text
    assert r.json()["id"] == "omega-lane" and r.json()["deleted"] is True
    rows = _journal(admin)
    assert len(rows) == before + 3 and rows[-1][:4] == ("exception-remove", "omega-lane", "api", EXC_AUTH)
    assert list(r.json()["journal"]["line"]) == ["ts", "action", "exception_id", "by", "authorization"]
    assert _get(client, "/exceptions/omega-lane").status_code == 404
    assert (
        admin.execute(
            "SELECT count(*) FROM lock_exception_lane WHERE exception_id = 'omega-lane'"
        ).fetchone()[0]
        == 0
    )


@pytest.mark.parametrize("auth", [None, "", "  ", "\u200b", "---"])
def test_exception_changes_without_authorization_are_refused_unjournaled(env, auth):
    client, admin = env
    extra = {} if auth is None else {"authorization": auth}
    before = _journal(admin)
    r = _post(client, "/exceptions", _exc_body(**extra))
    assert r.status_code == 422
    r = _put(client, "/exceptions/example-general", {"fields": {"purpose": "changed"}, **extra})
    assert r.status_code == 422
    r = client.request("DELETE", "/v1/exceptions/example-general", json=extra, headers=bearer(RW))
    assert r.status_code == 422
    assert _journal(admin) == before
    assert _get(client, "/exceptions/omega-lane").status_code == 404
    assert (
        _get(client, "/exceptions/example-general").json()["fields"]["purpose"] == "example general exception"
    )


def test_refused_exception_requests_write_no_journal_row(env):
    client, admin = env
    before = _journal(admin)
    token = "ghp_" + "Ab1" * 12
    cases = [
        (
            "POST",
            "/exceptions",
            {"id": "omega-bad", "fields": {"purpose": "a #b"}, "authorization": EXC_AUTH},
        ),
        ("POST", "/exceptions", {"id": "example-general", "fields": {}, "authorization": EXC_AUTH}),  # 409
        ("PUT", "/exceptions/no-such-exception", {"fields": {}, "authorization": EXC_AUTH}),  # 404
        ("DELETE", "/exceptions/no-such-exception", {"authorization": EXC_AUTH}),  # 404
        ("POST", "/exceptions", {**_exc_body(), "authorization": token}),
        ("DELETE", "/exceptions/example-general", {"authorization": "a\nb"}),
    ]
    for method, path, body in cases:
        r = client.request(method, f"/v1{path}", json=body, headers=bearer(RW))
        assert r.status_code in (404, 409, 422), (path, r.status_code)
        assert token not in r.text
    assert _journal(admin) == before
    ro = client.request(
        "DELETE", "/v1/exceptions/example-general", json={"authorization": EXC_AUTH}, headers=bearer(RO)
    )
    assert ro.status_code == 403 and _journal(admin) == before


def test_identical_exception_put_is_a_no_op_without_journal_row(env):
    client, admin = env
    general = _get(client, "/exceptions/example-general").json()
    before = _journal(admin)
    body = {"fields": general["fields"], "field_order": general["field_order"], "authorization": EXC_AUTH}
    r = _put(client, "/exceptions/example-general", body)
    assert r.status_code == 200 and r.json()["journal"] is None
    assert _journal(admin) == before


def test_exception_lines_push_as_known_and_export_renders(env):
    """B9-D1: lockops appends the returned line locally; its push is idempotent (known), and the export with
    these journal rows passes snapshot.validate and renders through the lock-registry generator (T26)."""
    from msm_inventory import snapshot
    from msm_inventory.generators import lock_registry

    client, admin = env
    r = _post(client, "/exceptions", _exc_body(authorization=EXC_AUTH))
    journal = r.json()["journal"]
    r = _post(client, "/lock/audit", {"lines": [journal]})
    assert r.status_code == 200 and r.json() == {"stored": 0, "known": 1}
    r = _post(client, "/lock/audit/known", {"natural_keys": [journal["natural_key"]]})
    assert r.json() == {"known": [journal["natural_key"]]}
    doc = _get(client, "/export").json()
    assert snapshot.validate(doc) == []
    assert doc["lock_audit"][-1]["line"] == journal["line"]
    text = lock_registry.render_lock_registry(doc)
    assert '- id: "omega-lane"' in text


def test_a_chunked_delete_body_over_the_cap_is_413():
    """DELETE /v1/exceptions/{id} reads a body (B9-D1), so the gate caps DELETE bodies like POST/PUT."""
    import asyncio

    from test_api_core import _gate_app, _run

    chunks = [b"x" * 600] * 50
    status, pulled = asyncio.run(_run(_gate_app(), "DELETE", "/v1/exceptions/omega", bearer(RW), chunks))
    assert status == 413 and pulled == 2


def test_r16_events_are_filtered_by_the_exact_kind(env):
    """I14:r16: a client may post a kind that differs from a reserved one by a visible ASCII character
    ('host-text', 'llm_history'); readers compare the kind exactly, so GET /v1/events?kind=host:text never
    lists it."""
    client, _ = env
    for kind in ("host-text", "host_text", "llm_history"):
        r = _post(client, "/events", {"host": "mr-gamma-nas", "kind": kind, "detail": {"note": "x"}})
        assert r.status_code == 201, r.text
    for reserved in ("host:text", "llm-history"):
        listed = _get(client, f"/events?kind={reserved}").json()
        assert {e["kind"] for e in listed} <= {reserved}
    assert [e["kind"] for e in _get(client, "/events?kind=host-text").json()] == ["host-text"]
