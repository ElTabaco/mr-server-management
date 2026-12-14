"""T14B: POST /v1/hosts/{name}/rename (plan 1.6 Rename, A3, c2-e1) - one transaction over every structured
place the old name lives; lanes recomputed and asserted unchanged; history kept. The API runs as msm_app."""

import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from psycopg.types.json import Jsonb
from test_api_core import RO, RW, bearer, make_client

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}


@pytest.fixture
def env(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        f.service(admin, "example-api", endpoint_url="http://mr-delta-server.lan:8080/api")
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def _rename(client, name, body, token=RW):
    return client.post(f"/v1/hosts/{name}/rename", json=body, headers=bearer(token))


def _export(client) -> dict:
    return client.get("/v1/export", headers=bearer(RO)).json()


def _host_id(admin, name):
    row = admin.execute("SELECT id FROM host WHERE name = %s", (name,)).fetchone()
    return row[0] if row else None


def _structured_values(doc: dict) -> list[str]:
    """Every structured place a host name can live in the export."""
    out = []
    for h in doc["hosts"]:
        out += [h["name"], *h["aliases"]]
        out += [n for a in h["artifacts"].values() for n in a["names"]]
        out += [v for _k, v in h["ssh_options"]]
        if h["llm"]:
            out.append(h["llm"]["record_name"])
    out += [s["endpoint_url"] or "" for s in doc["services"]]
    out += [v for e in doc["lock_exceptions"] for v in e["fields"].values() if isinstance(v, str)]
    return out


def _lanes(doc: dict) -> set:
    return {
        (e["id"], ln["lane"], ln["host"], tuple(ln["keys"]))
        for e in doc["lock_exceptions"]
        for ln in e["lanes"]
    }


# ---------------------------------------------------------------- (a) + (b)


def test_rename_of_the_container_host_rewrites_hostkeyalias_and_artifact_names(env):
    client, admin = env
    hid = _host_id(admin, "mr-eta-device")
    r = _rename(client, "mr-eta-device", {"new_name": "mr-theta-box"})
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["renamed"] == {"old": "mr-eta-device", "new": "mr-theta-box"}
    assert body["changed"]["host"] == 1 and body["changed"]["ssh_host_option"] == 1
    assert any(x["kind"] == "known_hosts" for x in body["followups"])
    doc = _export(client)
    assert "mr-eta-device" not in _structured_values(doc)
    theta = next(h for h in doc["hosts"] if h["name"] == "mr-theta-box")
    assert ["HostKeyAlias", "mr-theta-box"] in theta["ssh_options"]
    assert theta["artifacts"]["ssh_config"]["names"][0] == "mr-theta-box"
    assert (
        theta["is_container_host"]
        == next(h for h in EXPECTED["hosts"] if h["name"] == "mr-eta-device")["is_container_host"]
    )
    assert _host_id(admin, "mr-theta-box") == hid


def test_rename_of_delta_keeps_lanes_by_id_and_rewrites_lane_values_and_urls(env):
    client, admin = env
    hid = _host_id(admin, "mr-delta-server")
    before = _export(client)
    audit_before = admin.execute("SELECT count(*) FROM lock_audit WHERE host_id = %s", (hid,)).fetchone()[0]
    r = _rename(
        client,
        "mr-delta-server",
        {"new_name": "mr-kappa-box", "aliases": {"delta-server": "kappa-server"}, "secret_refs": "keep"},
    )
    assert r.status_code == 200, r.text
    doc = _export(client)
    values = _structured_values(doc)
    assert "mr-delta-server" not in values and "delta-server" not in values
    exc = {e["id"]: e for e in doc["lock_exceptions"]}
    assert exc["example-review"]["fields"]["fallback_for_review"] == "mr-kappa-box"
    assert exc["example-review"]["fields"]["fallback_url"] == "http://kappa-server.invalid:8080/v1"
    assert exc["example-inference"]["fields"]["host"] == "mr-kappa-box"
    assert exc["example-inference"]["fields"]["url"] == "http://192.0.2.21:8080/v1"  # IPs are not renamed
    old_lanes = {
        (e, ln, "mr-kappa-box" if h == "mr-delta-server" else h, k) for e, ln, h, k in _lanes(before)
    }
    assert _lanes(doc) == old_lanes
    lane_hosts = admin.execute(
        "SELECT exception_id, lane FROM lock_exception_lane WHERE host_id = %s ORDER BY 1", (hid,)
    ).fetchall()
    assert lane_hosts == [("example-inference", "main"), ("example-review", "fallback")]
    svc = {s["name"]: s for s in doc["services"]}
    assert svc["example-api"]["endpoint_url"] == "http://mr-kappa-box.lan:8080/api"
    kappa = next(h for h in doc["hosts"] if h["name"] == "mr-kappa-box")
    assert kappa["aliases"] == ["mr-delta", "kappa-server"]
    assert kappa["llm"]["record_name"] == "kappa-server"  # record named by the renamed alias
    assert _host_id(admin, "mr-kappa-box") == hid
    assert (
        admin.execute("SELECT count(*) FROM lock_audit WHERE host_id = %s", (hid,)).fetchone()[0]
        == audit_before
    )
    ev = admin.execute(
        "SELECT kind, detail FROM event WHERE host_id = %s AND kind = 'rename'", (hid,)
    ).fetchall()
    assert ev == [
        (
            "rename",
            {"old": "mr-delta-server", "new": "mr-kappa-box", "aliases": {"delta-server": "kappa-server"}},
        )
    ]
    assert any(x["kind"] == "llm_provider_keys" for x in r.json()["followups"])


def test_after_a_rename_old_name_mentions_are_history_or_free_text_only(env):
    client, _ = env
    assert _rename(client, "mr-delta-server", {"new_name": "mr-kappa-box"}).status_code == 200
    rows = client.get("/v1/mentions", params={"term": "mr-delta-server"}, headers=bearer(RW)).json()
    assert rows and {x["kind"] for x in rows} <= {"history", "free_text"}


# ---------------------------------------------------------------- (c) a recycled old name inherits nothing


def test_a_new_host_with_the_old_name_inherits_nothing(env):
    client, admin = env
    assert _rename(client, "mr-delta-server", {"new_name": "mr-kappa-box"}).status_code == 200
    r = client.post("/v1/hosts", json={"name": "mr-delta-server", "group": "lab"}, headers=bearer(RW))
    assert r.status_code == 201, r.text
    new_id = _host_id(admin, "mr-delta-server")
    doc = _export(client)
    assert not [ln for e in doc["lock_exceptions"] for ln in e["lanes"] if ln["host"] == "mr-delta-server"]
    assert not [v for e in doc["lock_exceptions"] for v in e["fields"].values() if v == "mr-delta-server"]
    others = [h for h in doc["hosts"] if h["name"] != "mr-delta-server"]
    assert "mr-delta-server" not in [n for h in others for a in h["artifacts"].values() for n in a["names"]]
    assert set(r.json()["artifacts"]) == {"lock_registry", "server_groups"}
    assert admin.execute("SELECT count(*) FROM event WHERE host_id = %s", (new_id,)).fetchone()[0] == 0
    actions = admin.execute("SELECT action FROM lock_audit WHERE host_id = %s", (new_id,)).fetchall()
    assert actions == [("add",)]


# ---------------------------------------------------------------- refusals


def test_an_unlocked_host_is_409_relock_first(env):
    client, _ = env
    before = _export(client)
    r = _rename(client, "mr-alpha-server", {"new_name": "mr-iota-box"})
    assert r.status_code == 409 and r.json()["error"] == "relock-first"
    assert _export(client) == before


def _omega(client):
    body = {
        "name": "mr-omega-server",
        "group": "lab",
        "access": [{"protocol": "ssh", "port": 22, "sudo_secret_ref": "MR_OMEGA_SERVER_SUDO_PASSWORD"}],
    }
    assert client.post("/v1/hosts", json=body, headers=bearer(RW)).status_code == 201


def test_a_secret_ref_with_the_old_token_needs_a_decision(env):
    client, _ = env
    _omega(client)
    before = _export(client)
    r = _rename(client, "mr-omega-server", {"new_name": "mr-omega-box"})
    assert r.status_code == 409 and r.json()["error"] == "secret-refs-decision"
    assert r.json()["refs"] == ["MR_OMEGA_SERVER_SUDO_PASSWORD"]
    assert _export(client) == before


@pytest.mark.parametrize(
    ("decision", "ref"),
    [("keep", "MR_OMEGA_SERVER_SUDO_PASSWORD"), ("rename", "MR_OMEGA_BOX_SUDO_PASSWORD")],
)
def test_secret_refs_keep_or_rename(env, decision, ref):
    client, _ = env
    _omega(client)
    r = _rename(client, "mr-omega-server", {"new_name": "mr-omega-box", "secret_refs": decision})
    assert r.status_code == 200, r.text
    host = client.get("/v1/hosts/mr-omega-box", headers=bearer(RO)).json()
    assert host["access"][0]["sudo_secret_ref"] == ref
    assert any(x["kind"] == "secret_store_key" for x in r.json()["followups"]) is (decision == "rename")


def test_forced_lane_drift_rolls_everything_back(env):
    client, admin = env
    admin.execute(
        "INSERT INTO lock_exception (id, fields, field_order, sort_order) VALUES ('example-x', %s, %s, 90)",
        (Jsonb({"host": "mr-kappa-box", "purpose": "dangling"}), ["host", "purpose"]),
    )
    before = _export(client)
    r = _rename(client, "mr-delta-server", {"new_name": "mr-kappa-box"})
    assert r.status_code == 500 and r.json()["error"] == "lane-drift"
    assert _export(client) == before


@pytest.mark.parametrize(
    ("body", "status"),
    [
        ({"new_name": "mr-beta-server"}, 409),
        ({"new_name": "mr-beta"}, 409),
        ({"new_name": "Bad Name!"}, 422),
        ({"new_name": "mr-kappa-box", "aliases": {"not-an-alias": "x-y"}}, 422),
        ({"new_name": "mr-kappa-box", "aliases": {"mr-delta": "Bad Alias!"}}, 422),
        ({"new_name": "mr-kappa-box", "secret_refs": "maybe"}, 422),
        ({}, 422),
    ],
    ids=["name-taken", "alias-of-other", "bad-name", "unknown-alias", "bad-alias", "bad-decision", "empty"],
)
def test_bad_or_taken_names_are_refused_and_nothing_changes(env, body, status):
    client, _ = env
    before = _export(client)
    r = _rename(client, "mr-delta-server", body)
    assert r.status_code == status, r.text
    assert _export(client) == before


def test_a_new_name_that_was_an_alias_drops_that_alias(env):
    client, _ = env
    r = _rename(client, "mr-delta-server", {"new_name": "mr-delta"})
    assert r.status_code == 200, r.text
    host = client.get("/v1/hosts/mr-delta", headers=bearer(RO)).json()
    assert host["name"] == "mr-delta" and host["aliases"] == ["delta-server"]


def test_unknown_host_is_404_and_ro_is_403(env):
    client, _ = env
    assert _rename(client, "mr-omega-nas", {"new_name": "mr-tau-box"}).status_code == 404
    assert _rename(client, "mr-delta-server", {"new_name": "mr-kappa-box"}, token=RO).status_code == 403


# ---------------------------------------------------------------- B8 rework (T14B:r1, r2)


def test_unrewritten_structured_mentions_of_the_old_name_are_followups(env):
    client, admin = env
    delta, beta = _host_id(admin, "mr-delta-server"), _host_id(admin, "mr-beta-server")
    admin.execute("UPDATE host SET device_hostname = 'mr-delta-server' WHERE id = %s", (delta,))
    admin.execute(
        "UPDATE llm_server SET endpoint = 'http://mr-delta-server:8080/v1' WHERE host_id = %s", (beta,)
    )
    r = _rename(client, "mr-delta-server", {"new_name": "mr-kappa-box", "secret_refs": "keep"})
    assert r.status_code == 200, r.text
    structured = {(x["table"], x["field"]) for x in r.json()["followups"] if x["kind"] == "structured"}
    assert {("host", "device_hostname"), ("llm_server", "endpoint")} <= structured
    remaining = client.get("/v1/mentions", params={"term": "mr-delta-server"}, headers=bearer(RW)).json()
    listed = {(x["table"], x["row"], x["field"]) for x in r.json()["followups"] if "table" in x}
    assert {(m["table"], m["row"], m["field"]) for m in remaining if m["kind"] != "history"} <= listed


def test_the_old_name_can_be_kept_as_an_alias_in_the_same_call(env):
    client, admin = env
    r = _rename(
        client,
        "mr-delta-server",
        {"new_name": "mr-kappa-box", "aliases": {"mr-delta": "mr-delta-server"}, "secret_refs": "keep"},
    )
    assert r.status_code == 200, r.text
    aliases = admin.execute(
        "SELECT array_agg(alias ORDER BY ord) FROM host_alias WHERE host_id = %s",
        (_host_id(admin, "mr-kappa-box"),),
    ).fetchone()[0]
    assert aliases == ["mr-delta-server", "delta-server"]


def test_an_alias_cannot_be_renamed_and_become_the_new_name_at_once(env):
    client, _ = env
    before = _export(client)
    r = _rename(
        client,
        "mr-delta-server",
        {"new_name": "mr-delta", "aliases": {"mr-delta": "mr-kappa"}, "secret_refs": "keep"},
    )
    assert r.status_code == 422 and r.json()["error"] == "invalid-rename"
    assert _export(client) == before


def test_the_leading_name_of_the_hosts_own_ssh_comment_follows_the_rename(env):
    """T59B: the ssh_config parser attributes a host comment by its first line `# <name|alias>`; a comment
    that keeps the old name makes the generated config unparseable (generation refused). Only that leading
    token of the host's OWN ssh_config comment lines is rewritten; other text stays free text."""
    client, admin = env
    eid = _host_id(admin, "mr-eta-device")
    admin.execute(
        "UPDATE artifact_entry SET comment_before = %s WHERE host_id = %s AND artifact = 'ssh_config'",
        (["# mr-eta-device: example container host", "# mr-eta is also the jump to mr-eta-device"], eid),
    )
    r = _rename(client, "mr-eta-device", {"new_name": "mr-omega-device", "secret_refs": "keep"})
    assert r.status_code == 200, r.text
    row = admin.execute(
        "SELECT comment_before FROM artifact_entry WHERE host_id = %s AND artifact = 'ssh_config'", (eid,)
    ).fetchone()[0]
    assert row == ["# mr-omega-device: example container host", "# mr-eta is also the jump to mr-eta-device"]


@pytest.mark.parametrize(
    "first", ["# mr-gamma-nas.lan storage", "# mr-gamma-nas-2 note", "# mr-gamma-nas: storage"]
)
def test_a_comment_written_through_the_api_still_renders_after_a_rename(env, first):
    """REL-2 (issue #14 audit): any first line PUT .../artifacts/ssh_config accepts is rewritten by the rename
    so the generated ssh config still re-parses (the old look-ahead left '.lan' / '-2' lines behind)."""
    from msm_inventory.generators.ssh_config import render_ssh_config

    client, admin = env
    body = {"comment_before": [first, "# second line"], "source": "owner:2026-12-13"}
    r = client.put("/v1/hosts/mr-gamma-nas/artifacts/ssh_config", json=body, headers=bearer(RW))
    assert r.status_code == 200, r.text
    render_ssh_config(_export(client))
    r = _rename(client, "mr-gamma-nas", {"new_name": "mr-omega-nas", "secret_refs": "keep"})
    assert r.status_code == 200, r.text
    host = next(h for h in _export(client)["hosts"] if h["name"] == "mr-omega-nas")
    assert host["artifacts"]["ssh_config"]["comment_before"] == [
        first.replace("mr-gamma-nas", "mr-omega-nas"),
        "# second line",
    ]
    assert "Host mr-omega-nas\n" in render_ssh_config(_export(client))


def _ssh_comment(admin, name):
    return admin.execute(
        "SELECT comment_before FROM artifact_entry WHERE host_id = %s AND artifact = 'ssh_config'",
        (_host_id(admin, name),),
    ).fetchone()[0]


def _set_ssh_entry(admin, name, aliases, names, comment):
    hid = _host_id(admin, name)
    admin.execute("DELETE FROM host_alias WHERE host_id = %s", (hid,))
    for i, alias in enumerate(aliases):
        admin.execute("INSERT INTO host_alias (host_id, alias, ord) VALUES (%s, %s, %s)", (hid, alias, i))
    admin.execute(
        "UPDATE artifact_entry SET names = %s, comment_before = %s"
        " WHERE host_id = %s AND artifact = 'ssh_config'",
        (names, comment, hid),
    )


def test_an_alias_only_rename_keeps_a_comment_that_starts_with_the_unchanged_name(env):
    """I14:r8 (a): mr-eta-device keeps its name, alias mr-eta -> eta. The comment starts with the UNCHANGED
    longer name mr-eta-device, so it stays as it is (it was rewritten to '# eta-device: ...')."""
    from msm_inventory.generators.ssh_config import render_ssh_config

    client, admin = env
    before = _ssh_comment(admin, "mr-eta-device")
    assert before == ["# mr-eta-device: example container host"]
    body = {"new_name": "mr-eta-device", "aliases": {"mr-eta": "eta"}, "secret_refs": "keep"}
    r = _rename(client, "mr-eta-device", body)
    assert r.status_code == 200, r.text
    assert _ssh_comment(admin, "mr-eta-device") == before
    assert "artifact_entry.comment_before" not in r.json()["changed"]
    render_ssh_config(_export(client))


@pytest.mark.parametrize(
    ("aliases", "names", "rename", "comment"),
    [
        # r8 (b): a kept alias mr-gamma-nas.lan extends the renamed name
        (
            ["mr-gamma-nas.lan"],
            ["mr-gamma-nas", "mr-gamma-nas.lan"],
            {"new_name": "mr-omega-nas", "secret_refs": "keep"},
            ["# mr-gamma-nas.lan storage"],
        ),
        # REL-5 (1): the host name is no Host pattern; the comment names the longer pattern
        (
            [],
            ["mr-gamma-nas.lan", "192.0.2.30"],
            {"new_name": "mr-gamma-store", "secret_refs": "keep"},
            ["# mr-gamma-nas.lan storage"],
        ),
        # REL-5 (2): alias 'nas' renamed to 'store', pattern 'nas.lan' kept
        (
            ["nas"],
            ["nas.lan", "mr-gamma-nas"],
            {"new_name": "mr-gamma-nas", "aliases": {"nas": "store"}, "secret_refs": "keep"},
            ["# nas.lan storage box"],
        ),
    ],
)
def test_a_comment_naming_an_unchanged_longer_pattern_is_kept_and_still_renders(
    env, aliases, names, rename, comment
):
    """I14:r8 (b) / REL-5: the lead is matched over the entry's old Host patterns (longest first); a renamed
    name that is only a prefix of the pattern the line starts with leaves the line alone, and generation still
    works."""
    from msm_inventory.generators.ssh_config import render_ssh_config

    client, admin = env
    _set_ssh_entry(admin, "mr-gamma-nas", aliases, names, comment)
    render_ssh_config(_export(client))
    r = _rename(client, "mr-gamma-nas", rename)
    assert r.status_code == 200, r.text
    assert _ssh_comment(admin, rename["new_name"]) == comment
    render_ssh_config(_export(client))


@pytest.mark.parametrize(
    ("aliases", "names", "rename", "comment", "after"),
    [
        # I14:r13 (E): mr-eta-device is no Host pattern of its imported entry; alias/pattern mr-eta -> eta
        (
            ["mr-eta"],
            ["mr-eta", "192.0.2.50"],
            {"new_name": "mr-eta-device", "aliases": {"mr-eta": "eta"}, "secret_refs": "keep"},
            ["# mr-eta-device: example container host"],
            ["# eta-device: example container host"],
        ),
        # I14:r13 (F): the host name (no pattern) is renamed, the pattern mr-eta is kept -> line unchanged
        (
            ["mr-eta"],
            ["mr-eta", "192.0.2.50"],
            {"new_name": "mr-zeta-box", "secret_refs": "keep"},
            ["# mr-eta-device: example container host"],
            ["# mr-eta-device: example container host"],
        ),
        # REL-7 reverse: a renamed alias mr-eta-box is no pattern and extends the kept pattern mr-eta
        (
            ["mr-eta", "mr-eta-box"],
            ["mr-eta", "192.0.2.50"],
            {"new_name": "mr-eta-device", "aliases": {"mr-eta-box": "store"}, "secret_refs": "keep"},
            ["# mr-eta-box note"],
            ["# mr-eta-box note"],
        ),
    ],
)
def test_the_comment_lead_follows_only_a_renamed_host_pattern_and_still_renders(
    env, aliases, names, rename, comment, after
):
    """I14:r13 / REL-7: the rename matches the comment lead over the entry's OLD Host patterns only - the
    parser's and PUT .../artifacts/ssh_config's own set - so a host name or alias that is no pattern never
    decides, and `inventory generate` still renders the file."""
    from msm_inventory.generators.ssh_config import render_ssh_config

    client, admin = env
    _set_ssh_entry(admin, "mr-eta-device", aliases, names, comment)
    render_ssh_config(_export(client))
    r = _rename(client, "mr-eta-device", rename)
    assert r.status_code == 200, r.text
    assert _ssh_comment(admin, rename["new_name"]) == after
    render_ssh_config(_export(client))


def _fresh_name(rnd, taken: set) -> str:
    """A name not in TAKEN; half of them extend a taken name with '-', '.' or '_' (the shapes REL-7 needs)."""
    pieces, seps = ["nas", "eta", "a", "b2", "x", "lan", "0"], ["-", ".", "_", ""]
    while True:
        if taken and rnd.random() < 0.5 and max(map(len, taken)) < 40:
            name = rnd.choice(sorted(taken)).rstrip("-.") + rnd.choice(["-", ".", "_"]) + rnd.choice(pieces)
        else:
            name = "q" + rnd.choice(pieces)
        for _ in range(rnd.randint(0, 2)):
            name += rnd.choice(seps) + rnd.choice(pieces)
        name += rnd.choice(["", "", "-", "."])
        if name not in taken:
            taken.add(name)
            return name


def test_property_an_accepted_and_rendering_comment_still_renders_after_any_rename(env):
    """I14:r13 / REL-7 property through the real route (seeded, bounded): for a chain of renames of one host
    with generated aliases, imported Host patterns that may omit or extend its names, and a first comment
    line the API rule accepts and the generator renders, the file still renders after the rename."""
    import random

    from msm_inventory import validate
    from msm_inventory.generators.ssh_config import render_ssh_config

    client, admin = env
    rnd = random.Random(1413)
    name, steps = "mr-gamma-nas", 0
    tails = ["", " x", ": note", ".lan y", "-2 z", "_x", "-", ".", "-box q", "2"]
    while steps < 60:
        taken = {name}
        aliases = [_fresh_name(rnd, taken) for _ in range(rnd.randint(0, 3))]
        own = [name, *aliases]
        patterns = [n for n in own if rnd.random() < 0.6] or [rnd.choice(own)]
        extra = [_fresh_name(rnd, taken) for _ in range(rnd.randint(0, 1))]
        patterns = list(dict.fromkeys([*patterns, *extra]))
        line = "# " + rnd.choice([*own, *patterns]) + rnd.choice(tails)
        if not validate.is_ssh_host_comment_start(line, patterns):
            continue
        steps += 1
        _set_ssh_entry(admin, name, aliases, patterns, [line])
        render_ssh_config(_export(client))
        renamed = [n for n in own if rnd.random() < 0.5] or [name]
        tokens = {old: _fresh_name(rnd, taken) for old in renamed}
        body = {
            "new_name": tokens.get(name, name),
            "aliases": {a: tokens[a] for a in aliases if a in tokens},
            "secret_refs": "keep",
        }
        r = _rename(client, name, body)
        assert r.status_code == 200, (body, r.text)
        name = body["new_name"]
        try:
            render_ssh_config(_export(client))
        except Exception as exc:  # pragma: no cover - the assertion message names the case
            raise AssertionError((line, own, patterns, tokens, _ssh_comment(admin, name))) from exc
