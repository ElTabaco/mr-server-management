"""Issue #14: per-host generated-text fields written through the API with a required source.

- PATCH /v1/hosts/{name}/vault-row {cells: {<column>: text | null}, source}: merges the cells of the host's
  vault_row (null removes a cell). A column is one of the host group's vault columns (default
  server_groups.DEFAULT_COLUMNS) except the derived ones (Host, RAM, Disk); a stored cell outside them may
  only be removed. A value is a markdown cell (single line, no HTML comment marker), not blank, without
  leading/trailing whitespace (the parser strips cells), not secret-shaped.
- PUT /v1/hosts/{name}/artifacts/{artifact} {comment_before: [lines], source}: replaces the comment lines of
  the host's existing artifact entry. Lines are comments ('#' first, single line, at most MAX lines);
  ssh_config: the first line names one of the entry's Host patterns (`# <pattern>`, the parser's split
  rule); server_groups and lock_registry render no host comment, so only an empty list is accepted.
- source: an msm-snapshot/2 source object or a PREFIX:REF string (msm_inventory.sources). Required.
- Every changed path is journaled as an event (kind host:text, action vault_row:cell or
  artifact:comment_before, detail {path, old, new, source, by}, source = the source ref); host:text is a
  reserved event kind (POST/DELETE /v1/events refuse). Both words hold a ':' and so can never be a host name
  (B12:d2 without a migration).
- Refusals write nothing. Generated files render from the result (cross-checked with the real generators).
"""

import copy
import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, RW, bearer, make_client

from msm_api.routes import host_texts
from msm_inventory.generators import RenderError
from msm_inventory.generators import server_groups as sg_gen
from msm_inventory.generators.ssh_config import render_ssh_config
from msm_inventory.generators.ssh_sudo import render_ssh_sudo
from msm_inventory.parsers import server_groups as sg_parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
SUDO_TEMPLATE = (FIX / "ssh-sudo").read_text(encoding="utf-8")
SG_GENERATED = (FIX / "Server-Groups.generated.md").read_text(encoding="utf-8")
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
OWNER = {"kind": "owner", "ref": "owner:2026-12-13", "at": "2026-12-13T10:00:00Z"}


@pytest.fixture
def env(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def _export(client) -> dict:
    return client.get("/v1/export", headers=bearer(RO)).json()


def _host(doc: dict, name: str) -> dict:
    return next(h for h in doc["hosts"] if h["name"] == name)


def _cells(client, name: str) -> dict:
    return (_host(_export(client), name)["vault_row"] or {}).get("cells")


def _vault(client, name: str, body: dict, token: str = RW):
    return client.patch(f"/v1/hosts/{name}/vault-row", json=body, headers=bearer(token))


def _comment(client, name: str, artifact: str, body: dict, token: str = RW):
    return client.put(f"/v1/hosts/{name}/artifacts/{artifact}", json=body, headers=bearer(token))


def _events(admin, kind: str = "host:text") -> list[tuple]:
    return admin.execute(
        "SELECT h.name, e.action, e.detail, e.source FROM event e JOIN host h ON h.id = e.host_id"
        " WHERE e.kind = %s ORDER BY e.id",
        (kind,),
    ).fetchall()


def _sg_row(text: str, host: str) -> dict:
    for section in sg_parser.parse(text).groups:
        assert section.block is not None
        for row in section.rows:
            if row.cells.get("Host") == host:
                return row.cells
    raise AssertionError(host)


# ---------------------------------------------------------------- vault_row cells


def test_a_vault_cell_is_written_with_its_source_and_journaled(env):
    client, admin = env
    r = _vault(
        client, "mr-beta-server", {"cells": {"Role/Status": "LLM inference, model B"}, "source": OWNER}
    )
    assert r.status_code == 200, r.text
    assert r.json()["vault_row"]["cells"] == {
        "Access": "ssh key, sudo",
        "Role/Status": "LLM inference, model B",
    }
    assert _cells(client, "mr-beta-server")["Role/Status"] == "LLM inference, model B"
    [(host, action, detail, source)] = _events(admin)
    assert (host, action, source) == ("mr-beta-server", "vault_row:cell", "owner:2026-12-13")
    assert detail["path"] == "vault_row.cells.Role/Status"
    assert (detail["old"], detail["new"]) == ("LLM inference, active", "LLM inference, model B")
    assert detail["source"] == OWNER
    assert detail["by"].startswith("api:PATCH /v1/hosts/{name}/vault-row:")


def test_the_generated_server_groups_row_shows_the_new_cell(env):
    client, _ = env
    assert (
        _vault(client, "mr-beta", {"cells": {"Role/Status": "LLM, new model"}, "source": OWNER}).status_code
        == 200
    )
    text = sg_gen.render_server_groups(_export(client), SG_GENERATED).text
    assert _sg_row(text, "mr-beta-server")["Role/Status"] == "LLM, new model"
    assert sg_gen.render_server_groups(_export(client), text).text == text  # a fixed point again


def test_the_source_may_be_a_prefix_ref_string(env):
    client, admin = env
    r = _vault(client, "mr-beta-server", {"cells": {"Access": "ssh key"}, "source": "vault:Projects/x.md#L1"})
    assert r.status_code == 200, r.text
    [(_h, _a, detail, source)] = _events(admin)
    assert source == "vault:Projects/x.md#L1"
    assert detail["source"]["kind"] == "notes"


@pytest.mark.parametrize(
    "source",
    [
        None,
        "",
        "nope",
        "owner:",
        "vault:no-anchor",
        {"kind": "owner"},
        {"kind": "bogus", "ref": "x", "at": "y"},
        7,
    ],
)
def test_a_write_without_a_valid_source_is_refused(env, source):
    client, admin = env
    body = {"cells": {"Access": "ssh key"}}
    if source is not None:
        body["source"] = source
    before = _export(client)
    r = _vault(client, "mr-beta-server", body)
    assert r.status_code == 422, r.text
    assert r.json()["error"] == "invalid-vault-row"
    assert _export(client) == before and _events(admin) == []


@pytest.mark.parametrize(
    ("cells", "path"),
    [
        ({"Bogus": "x"}, "$.cells.Bogus"),
        ({"Host": "x"}, "$.cells.Host"),
        ({"RAM": "64 GB"}, "$.cells.RAM"),
        ({"Disk": "1 TB"}, "$.cells.Disk"),
        ({"Access": "two\nlines"}, "$.cells.Access"),
        ({"Access": "tab\there"}, "$.cells.Access"),
        ({"Access": "a <!-- b"}, "$.cells.Access"),
        ({"Access": " padded"}, "$.cells.Access"),
        ({"Access": "padded "}, "$.cells.Access"),
        ({"Access": ""}, "$.cells.Access"),
        ({"Access": 8080}, "$.cells.Access"),
        ({"Access": "x" * 2001}, "$.cells.Access"),
        ({"Access": "key ghp_" + "h" * 36}, "$.cells.Access"),
        ({}, "$.cells"),
    ],
)
def test_bad_cells_are_refused_and_nothing_is_written(env, cells, path):
    client, admin = env
    before = _export(client)
    r = _vault(client, "mr-beta-server", {"cells": cells, "source": OWNER})
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["error"] == "invalid-vault-row"
    assert path in [i["path"] for i in body["issues"]]
    assert "ghp_" not in r.text and "\\n" not in json.dumps(body["issues"])
    assert _export(client) == before and _events(admin) == []


def test_unknown_body_keys_are_refused(env):
    client, _ = env
    r = _vault(client, "mr-beta-server", {"cells": {"Access": "x"}, "source": OWNER, "sort_order": 5})
    assert r.status_code == 422 and r.json()["error"] == "invalid-vault-row"


def test_a_secret_shaped_column_name_is_never_echoed(env):
    client, admin = env
    key = "ghp_" + "k" * 36
    r = _vault(client, "mr-beta-server", {"cells": {key: "x"}, "source": OWNER})
    assert r.status_code == 422 and r.json()["error"] == "invalid-vault-row"
    assert key not in r.text
    assert _events(admin) == []


def test_null_removes_a_cell_and_a_stale_non_column_cell_may_only_be_removed(env):
    client, admin = env
    hid = admin.execute("SELECT id FROM host WHERE name = 'mr-beta-server'").fetchone()[0]
    admin.execute('UPDATE vault_row SET cells = cells || \'{"Note": "old"}\' WHERE host_id = %s', (hid,))
    assert _vault(client, "mr-beta-server", {"cells": {"Note": "new"}, "source": OWNER}).status_code == 422
    r = _vault(client, "mr-beta-server", {"cells": {"Note": None, "Access": None}, "source": OWNER})
    assert r.status_code == 200, r.text
    assert _cells(client, "mr-beta-server") == {"Role/Status": "LLM inference, active"}
    assert sorted(d["path"] for _h, _a, d, _s in _events(admin)) == [
        "vault_row.cells.Access",
        "vault_row.cells.Note",
    ]
    assert all(d["new"] is None for _h, _a, d, _s in _events(admin))


def test_an_unchanged_value_writes_no_event(env):
    client, admin = env
    r = _vault(
        client, "mr-beta-server", {"cells": {"Access": "ssh key, sudo", "Bogus": None}, "source": OWNER}
    )
    assert r.status_code == 200, r.text
    assert _events(admin) == []


def test_the_group_vault_columns_decide_the_known_columns(env):
    client, admin = env
    admin.execute(
        "UPDATE host_group SET vault_columns = ARRAY['Host', 'IP', 'Role', 'RAM'] WHERE name = 'compute'"
    )
    assert (
        _vault(client, "mr-beta-server", {"cells": {"Role": "LLM server"}, "source": OWNER}).status_code
        == 200
    )
    r = _vault(client, "mr-beta-server", {"cells": {"Access": "x"}, "source": OWNER})
    assert r.status_code == 422
    assert _vault(client, "mr-beta-server", {"cells": {"RAM": "1 GB"}, "source": OWNER}).status_code == 422


def test_the_ip_note_column_is_writable(env):
    client, _ = env
    r = _vault(client, "mr-alpha-server", {"cells": {"IP": "(eth1, static)"}, "source": OWNER})
    assert r.status_code == 200, r.text
    text = sg_gen.render_server_groups(_export(client), SG_GENERATED).text
    assert _sg_row(text, "mr-alpha-server")["IP"] == "192.0.2.10 (eth1, static)"


def test_a_host_without_a_vault_row_gets_one(env):
    client, admin = env
    new = {
        "name": "mr-omega-server",
        "group": "media",
        "interfaces": [{"ip": "192.0.2.60", "is_primary": True}],
        "access": [{"protocol": "ssh", "port": 22}],
        "ssh_options": [["HostName", "192.0.2.60"]],
    }
    assert client.post("/v1/hosts", json=new, headers=bearer(RW)).status_code == 201
    assert _host(_export(client), "mr-omega-server")["vault_row"] is None
    r = _vault(client, "mr-omega-server", {"cells": {"Role/Status": "spare"}, "source": OWNER})
    assert r.status_code == 200, r.text
    assert _cells(client, "mr-omega-server") == {"Role/Status": "spare"}
    text = sg_gen.render_server_groups(_export(client), SG_GENERATED).text
    assert _sg_row(text, "mr-omega-server")["Role/Status"] == "spare"


def test_unknown_host_is_404_and_the_read_token_is_refused(env):
    client, admin = env
    r = _vault(client, "mr-nope", {"cells": {"Access": "x"}, "source": OWNER})
    assert (r.status_code, r.json()["error"]) == (404, "host-not-found")
    r = _vault(client, "mr-beta-server", {"cells": {"Access": "x"}, "source": OWNER}, token=RO)
    assert r.status_code == 403
    assert _events(admin) == []


def test_lock_fields_are_refused(env):
    client, _ = env
    r = _vault(
        client, "mr-beta-server", {"cells": {"Access": "x"}, "source": OWNER, "lock": {"state": "UNLOCKED"}}
    )
    assert r.status_code == 422


SECRET_KEY = "ghp_" + "k" * 36


@pytest.mark.parametrize(
    ("route", "body"),
    [
        ("vault", {"cells": {SECRET_KEY: {"lock_seq": 1}}, "source": OWNER}),
        ("vault", {"cells": {"Access": "x"}, "source": {SECRET_KEY: {"lock_seq": 1}}}),
        ("comment", {"comment_before": [{SECRET_KEY: {"lock_seq": 1}}], "source": OWNER}),
    ],
)
def test_a_secret_shaped_key_above_a_lock_field_is_never_echoed(env, route, body):
    """SEC-1: the lock-fields answer lists paths; a secret-shaped key on such a path is never echoed."""
    client, admin = env
    if route == "vault":
        r = _vault(client, "mr-beta-server", body)
    else:
        r = _comment(client, "mr-beta-server", "ssh_config", body)
    assert r.status_code == 422, r.text
    assert SECRET_KEY not in r.text and "ghp_" not in r.text
    assert _events(admin) == []


# ---------------------------------------------------------------- artifacts.<artifact>.comment_before


def test_an_ssh_config_comment_is_written_journaled_and_rendered(env):
    client, admin = env
    lines = ["# mr-beta-server: LLM node, model B", "# key auth only"]
    r = _comment(client, "mr-beta-server", "ssh_config", {"comment_before": lines, "source": OWNER})
    assert r.status_code == 200, r.text
    assert r.json()["artifacts"]["ssh_config"]["comment_before"] == lines
    [(host, action, detail, source)] = _events(admin)
    assert (host, action, source) == ("mr-beta-server", "artifact:comment_before", OWNER["ref"])
    assert detail["path"] == "artifacts.ssh_config.comment_before"
    assert (detail["old"], detail["new"]) == (["# mr-beta-server: example LLM node"], lines)
    text = render_ssh_config(_export(client))
    assert "\n".join(lines) + "\nHost mr-beta-server mr-beta\n" in text


def test_the_comment_may_name_an_alias_and_may_be_cleared(env):
    client, _ = env
    r = _comment(
        client, "mr-beta-server", "ssh_config", {"comment_before": ["# mr-beta node"], "source": OWNER}
    )
    assert r.status_code == 200, r.text
    render_ssh_config(_export(client))
    r = _comment(client, "mr-beta-server", "ssh_config", {"comment_before": [], "source": OWNER})
    assert r.status_code == 200, r.text
    assert _host(_export(client), "mr-beta-server")["artifacts"]["ssh_config"]["comment_before"] == []
    render_ssh_config(_export(client))


def test_an_ssh_config_comment_the_parser_cannot_attribute_is_refused(env):
    """The cross-check: the same comment stored directly makes the real generator refuse the file."""
    client, admin = env
    bad = ["# LLM node, no host name first"]
    r = _comment(client, "mr-beta-server", "ssh_config", {"comment_before": bad, "source": OWNER})
    assert r.status_code == 422, r.text
    assert r.json()["issues"][0]["path"] == "$.comment_before[0]"
    snap = copy.deepcopy(_export(client))
    _host(snap, "mr-beta-server")["artifacts"]["ssh_config"]["comment_before"] = bad
    with pytest.raises(RenderError):
        render_ssh_config(snap)
    assert _events(admin) == []


def test_an_ssh_sudo_comment_is_written_and_rendered(env):
    client, _ = env
    r = _comment(client, "mr-beta", "ssh_sudo", {"comment_before": ["# compute, model B"], "source": OWNER})
    assert r.status_code == 200, r.text
    assert "    # compute, model B\n" in render_ssh_sudo(SUDO_TEMPLATE, _export(client))


@pytest.mark.parametrize(
    "lines",
    [
        ["#nospace"],
        ["#!x"],
        ["##"],
        ["# trailing "],
        ["#\u00a0nbsp"],
        ["# nbsp\u00a0"],
        ["# "],
        ["# a", "#b"],
    ],
)
def test_an_ssh_sudo_comment_the_parser_cannot_round_trip_is_refused(env, lines):
    """I14:r1 / REL-1, the cross-check: the API refuses exactly the lines that make the real ssh-sudo
    generator refuse the file when stored directly."""
    client, admin = env
    before = _export(client)
    r = _comment(client, "mr-beta", "ssh_sudo", {"comment_before": lines, "source": OWNER})
    assert r.status_code == 422, r.text
    bad = next(i for i, line in enumerate(lines) if line not in ("# a",))
    assert r.json()["error"] == "invalid-artifact-entry"
    assert f"$.comment_before[{bad}]" in [i["path"] for i in r.json()["issues"]]
    assert _export(client) == before and _events(admin) == []
    snap = copy.deepcopy(before)
    _host(snap, "mr-beta-server")["artifacts"]["ssh_sudo"]["comment_before"] = lines
    with pytest.raises(RenderError):
        render_ssh_sudo(SUDO_TEMPLATE, snap)


@pytest.mark.parametrize("lines", [["#"], ["# x"], ["#  two spaces", "#", "# end"]])
def test_well_formed_ssh_sudo_comments_are_written_and_render(env, lines):
    client, _ = env
    r = _comment(client, "mr-beta", "ssh_sudo", {"comment_before": lines, "source": OWNER})
    assert r.status_code == 200, r.text
    out = render_ssh_sudo(SUDO_TEMPLATE, _export(client))
    assert "".join(f"    {line}\n" for line in lines) in out


@pytest.mark.parametrize(
    ("artifact", "lines", "path"),
    [
        ("ssh_config", ["mr-beta-server no hash"], "$.comment_before[0]"),
        ("ssh_config", ["# mr-beta-server ok", "# two\nlines"], "$.comment_before[1]"),
        ("ssh_config", ["# mr-beta-server ok", "# \u2028sep"], "$.comment_before[1]"),
        ("ssh_config", ["# mr-beta-server " + "x" * 2000], "$.comment_before[0]"),
        ("ssh_config", ["# mr-beta-server token=ghp_" + "a" * 36], "$.comment_before[0]"),
        ("ssh_config", ["# mr-beta-server"] * (host_texts.MAX_COMMENT_LINES + 1), "$.comment_before"),
        ("ssh_config", "# mr-beta-server", "$.comment_before"),
        ("ssh_config", [7], "$.comment_before[0]"),
        ("ssh_sudo", ["no hash"], "$.comment_before[0]"),
        ("server_groups", ["# heading"], "$.comment_before"),
        ("lock_registry", ["# not rendered"], "$.comment_before"),
    ],
)
def test_bad_comments_are_refused_and_nothing_is_written(env, artifact, lines, path):
    client, admin = env
    before = _export(client)
    r = _comment(client, "mr-beta-server", artifact, {"comment_before": lines, "source": OWNER})
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["error"] == "invalid-artifact-entry"
    assert path in [i["path"] for i in body["issues"]]
    assert "ghp_" not in r.text
    assert _export(client) == before and _events(admin) == []


def test_an_empty_comment_list_for_server_groups_is_accepted_as_a_no_op(env):
    client, admin = env
    r = _comment(client, "mr-beta-server", "server_groups", {"comment_before": [], "source": OWNER})
    assert r.status_code == 200, r.text
    assert _events(admin) == []


def test_comment_refusals_for_source_artifact_and_entry(env):
    client, admin = env
    r = _comment(client, "mr-beta-server", "ssh_config", {"comment_before": ["# mr-beta x"]})
    assert (r.status_code, r.json()["error"]) == (422, "invalid-artifact-entry")
    r = _comment(client, "mr-beta-server", "llm_registry", {"comment_before": [], "source": OWNER})
    assert (r.status_code, r.json()["error"]) == (422, "unknown-artifact")
    r = _comment(
        client, "mr-zeta-device", "ssh_config", {"comment_before": ["# mr-zeta-device"], "source": OWNER}
    )
    assert (r.status_code, r.json()["error"]) == (404, "artifact-entry-not-found")
    r = _comment(client, "mr-nope", "ssh_config", {"comment_before": [], "source": OWNER})
    assert (r.status_code, r.json()["error"]) == (404, "host-not-found")
    body = {"comment_before": ["# mr-beta x"], "source": OWNER, "names": ["mr-beta-server"]}
    assert _comment(client, "mr-beta-server", "ssh_config", body).status_code == 422
    r = _comment(client, "mr-beta-server", "ssh_config", {"comment_before": [], "source": OWNER}, token=RO)
    assert r.status_code == 403
    assert _events(admin) == []


# ---------------------------------------------------------------- the journal


def test_host_text_events_cannot_be_forged_or_deleted(env):
    client, admin = env
    r = client.post(
        "/v1/events", json={"host": "mr-beta-server", "kind": "host:text", "detail": {}}, headers=bearer(RW)
    )
    assert r.status_code == 422 and r.json()["error"] == "reserved-kind"
    assert (
        _vault(client, "mr-beta-server", {"cells": {"Access": "ssh key"}, "source": OWNER}).status_code == 200
    )
    event_id = admin.execute("SELECT id FROM event WHERE kind = 'host:text'").fetchone()[0]
    r = client.delete(f"/v1/events/{event_id}", headers=bearer(RW))
    assert r.status_code == 409 and r.json()["error"] == "reserved-kind"


def test_the_event_kind_and_actions_can_never_name_a_host():
    """B12:d2 without a migration: ':' is outside the host-name rule, so the new vocabulary words can never
    be a host name or alias (msm_reserved_word stays as it is)."""
    from msm_inventory import validate

    for word in (host_texts.EVENT_KIND, *host_texts.EVENT_ACTIONS):
        with pytest.raises(validate.ValidationError):
            validate.check_host_name(word)


def test_derived_columns_match_the_generator():
    assert tuple(sg_gen.DEFAULT_COLUMNS) == host_texts.DEFAULT_COLUMNS
    assert set(host_texts.DERIVED_COLUMNS) == {"Host", *sg_gen.SIZE_COLUMNS}


# ---------------------------------------------------------------- races, missing entries


@pytest.mark.parametrize("route", ["vault", "comment"])
def test_a_host_deleted_between_resolve_and_lock_is_404(env, monkeypatch, route):
    """I14:r6 / REL-3: mentions.resolve found the host, the row lock finds none (deleted in between) ->
    404 host-not-found, not a 500."""
    from msm_api import mentions

    client, admin = env
    monkeypatch.setattr(mentions, "resolve", lambda conn, term: (987654321, term))
    if route == "vault":
        r = _vault(client, "mr-beta-server", {"cells": {"Access": "x"}, "source": OWNER})
    else:
        r = _comment(client, "mr-beta-server", "ssh_config", {"comment_before": [], "source": OWNER})
    assert (r.status_code, r.json()["error"]) == (404, "host-not-found")
    assert _events(admin) == []


@pytest.mark.parametrize("has_row", [True, False])
def test_a_host_without_a_server_groups_entry_gets_no_vault_row_write(env, has_row):
    """I14:r2: the generator renders a vault_row only for a host with a server_groups artifact entry, so a
    write for a host without one is 422 (it would be answered 200 and never rendered)."""
    client, admin = env
    hid = admin.execute("SELECT id FROM host WHERE name = 'mr-beta-server'").fetchone()[0]
    admin.execute("DELETE FROM artifact_entry WHERE host_id = %s AND artifact = 'server_groups'", (hid,))
    if not has_row:
        admin.execute("DELETE FROM vault_row WHERE host_id = %s", (hid,))
    before = _export(client)
    r = _vault(client, "mr-beta-server", {"cells": {"Access": "ssh key"}, "source": OWNER})
    assert r.status_code == 422, r.text
    body = r.json()
    assert body["error"] == "invalid-vault-row"
    assert body["issues"][0]["path"] == "$" and "server_groups" in body["issues"][0]["reason"]
    assert _export(client) == before and _events(admin) == []


def test_the_artifacts_match_the_snapshot_contract():
    """I14:r5: the artifact names the route accepts are the snapshot's (one list)."""
    from msm_inventory import snapshot

    assert host_texts.ARTIFACTS == snapshot.ARTIFACTS
    assert set(host_texts.COMMENTED) <= set(host_texts.ARTIFACTS)


# ---------------------------------------------------------------- I14:r3 round trips with host:text events


def _with_host_text_events(client) -> None:
    lines = ["# mr-beta-server: model B", "# key auth only"]
    for r in (
        _comment(client, "mr-beta-server", "ssh_config", {"comment_before": lines, "source": OWNER}),
        _comment(client, "mr-beta", "ssh_sudo", {"comment_before": ["#", "# b"], "source": OWNER}),
        _vault(client, "mr-zeta-device", {"cells": {"Access": "console"}, "source": OWNER}),
    ):
        assert r.status_code == 200, r.text


def test_the_journal_event_carries_the_write_time(env):
    client, admin = env
    _with_host_text_events(client)
    events = _events(admin)
    assert len(events) == 3
    for _h, _a, detail, _s in events:
        assert detail["at"].endswith("Z") and detail["at"][:4].isdigit()
        assert detail["at"] != OWNER["at"]  # the write time, not the source time


def test_export_validate_and_replace_import_keep_host_text_events(env):
    """I14:r3 (b): export -> snapshot.validate -> POST /v1/import/initial?replace=true -> equal export, and
    the import diff of the export shows no drift."""
    from msm_inventory import snapshot

    client, _admin = env
    _with_host_text_events(client)
    doc = _export(client)
    assert sum(e["kind"] == "host:text" for h in doc["hosts"] for e in h["events"]) == 3
    assert snapshot.validate(doc) == []
    r = client.post("/v1/import/initial?replace=true", json=doc, headers=bearer(RW))
    assert r.status_code == 200, r.text
    assert snapshot.normalize(_export(client)) == snapshot.normalize(doc)
    r = client.post("/v1/import/diff", json=doc, headers=bearer(RW))
    assert r.status_code == 200 and r.json() == {"drift": []}
    render_ssh_config(_export(client))
    render_ssh_sudo(SUDO_TEMPLATE, _export(client))


def test_rename_and_delete_of_a_host_with_host_text_events(env):
    """I14:r3 (d): the events follow the host through a rename; the generated files still render; a delete
    removes the host with its events."""
    client, admin = env
    _with_host_text_events(client)
    r = client.post(
        "/v1/hosts/mr-zeta-device/rename",
        json={"new_name": "mr-omega-server", "secret_refs": "keep"},
        headers=bearer(RW),
    )
    assert r.status_code == 200, r.text
    assert [h for h, _a, _d, _s in _events(admin)].count("mr-omega-server") == 1
    host = _host(_export(client), "mr-omega-server")
    assert sorted(e["kind"] for e in host["events"]) == ["host:text", "rename"]
    render_ssh_config(_export(client))
    sg_gen.render_server_groups(_export(client), SG_GENERATED)
    r = client.delete("/v1/hosts/mr-omega-server", headers=bearer(RW))
    assert r.status_code in (200, 204), r.text
    assert all(h != "mr-omega-server" for h, _a, _d, _s in _events(admin))
    assert len(_events(admin)) == 2
    render_ssh_config(_export(client))


# ---------------------------------------------------------------- PERF-3: shape limits before the scan


def _deep_body(levels: int, key: str) -> dict:
    node: dict = {"lock_seq": 1}
    for _ in range(levels):
        node = {key: node}
    return node


def _wide_cells(n: int) -> dict:
    return {f"Column-{i:05d}-" + "x" * 80: "value" for i in range(n)}


VAULT_KEYS, ENTRY_KEYS = ("cells", "source"), ("comment_before", "source")
TOO_BIG = {
    "900-levels": (VAULT_KEYS, {"cells": _deep_body(900, "k" * 9312), "source": OWNER}),
    "80000-keys": (VAULT_KEYS, {"cells": _wide_cells(80000), "source": OWNER}),
    "1-MiB-value": (VAULT_KEYS, {"cells": {"Access": "a" * (1 << 20)}, "source": OWNER}),
    "50-long-lines": (ENTRY_KEYS, {"comment_before": ["# " + "x" * 9000] * 50, "source": OWNER}),
    "nested-lines": (ENTRY_KEYS, {"comment_before": [[[["# x"]]]], "source": OWNER}),
}


@pytest.mark.parametrize("case", list(TOO_BIG))
def test_a_body_beyond_the_shape_limits_is_refused_before_the_secret_scan(monkeypatch, case):
    """PERF-3: depth, item count and string length are checked first (cheap, fixed text, nothing echoed),
    then the secret scan, then the lock-field paths - so one request cannot hold a worker for seconds.
    I14:r17: the order is counted, not timed - neither whole-body walk runs."""
    from msm_api.routes.resources import _Refused

    calls = {"secrets": 0, "lock_key_paths": 0}

    def counted(name, real):
        def wrapper(*args, **kwargs):
            calls[name] += 1
            return real(*args, **kwargs)

        return wrapper

    monkeypatch.setattr(host_texts, "_secrets", counted("secrets", host_texts._secrets))
    monkeypatch.setattr(host_texts, "lock_key_paths", counted("lock_key_paths", host_texts.lock_key_paths))
    keys, body = TOO_BIG[case]
    error = host_texts.VAULT_ERROR if keys == VAULT_KEYS else host_texts.ENTRY_ERROR
    with pytest.raises(_Refused) as exc:
        host_texts._body(body, keys, error)
    assert calls == {"secrets": 0, "lock_key_paths": 0}
    answer = json.loads(exc.value.response.body)
    assert exc.value.response.status_code == 422 and answer["error"] == error
    assert answer["issues"] == [answer["issues"][0]] and answer["issues"][0]["path"] == "$"
    assert answer["issues"][0]["kind"] == "structure"
    assert (
        "k" * 20 not in exc.value.response.body.decode() and "Column-" not in exc.value.response.body.decode()
    )


def test_a_deeply_nested_vault_body_is_422_through_the_route(env):
    client, admin = env
    r = _vault(client, "mr-beta-server", {"cells": _deep_body(900, "k"), "source": OWNER})
    assert r.status_code == 422 and r.json()["error"] == host_texts.VAULT_ERROR, r.text
    assert _events(admin) == []


def test_a_host_without_a_server_groups_entry_can_still_remove_stale_cells(env):
    """I14:r10: only a value write needs the server_groups entry; null removes a stored (stale) cell of such
    a host - journaled - and a mix of null and a value is still 422."""
    client, admin = env
    hid = admin.execute("SELECT id FROM host WHERE name = 'mr-beta-server'").fetchone()[0]
    admin.execute("DELETE FROM artifact_entry WHERE host_id = %s AND artifact = 'server_groups'", (hid,))
    stored = admin.execute("SELECT cells FROM vault_row WHERE host_id = %s", (hid,)).fetchone()[0]
    col = sorted(stored)[0]
    other = sorted(stored)[-1]
    assert col != other
    r = _vault(client, "mr-beta-server", {"cells": {col: None, other: "x"}, "source": OWNER})
    assert r.status_code == 422 and r.json()["error"] == "invalid-vault-row", r.text
    assert _events(admin) == []
    r = _vault(client, "mr-beta-server", {"cells": {col: None}, "source": OWNER})
    assert r.status_code == 200, r.text
    cells = admin.execute("SELECT cells FROM vault_row WHERE host_id = %s", (hid,)).fetchone()[0]
    assert col not in cells and cells == {k: val for k, val in stored.items() if k != col}
    assert [(e[1], e[2]["path"], e[2]["new"]) for e in _events(admin)] == [
        ("vault_row:cell", f"vault_row.cells.{col}", None)
    ]
    # no stored row and only nulls: nothing to remove, nothing written
    admin.execute("DELETE FROM vault_row WHERE host_id = %s", (hid,))
    r = _vault(client, "mr-beta-server", {"cells": {col: None}, "source": OWNER})
    assert r.status_code == 200, r.text
    assert admin.execute("SELECT count(*) FROM vault_row WHERE host_id = %s", (hid,)).fetchone()[0] == 0


@pytest.mark.parametrize(
    "value",
    [
        "<img src=x onerror=alert(1)>",
        "![t](https://example.org/p.png)",
        "[x](javascript:alert(1))",
        "a <b>c</b>",
        # audit SEC-3 (cycle 3) / I14:r14: character references in the scheme, upper-case schemes
        "[x](javascript&colon;alert(1))",
        "[x](javascript&#58;alert(1))",
        "[x](&#106;avascript:alert(1))",
        "[x](&#x6A;avascript:alert(1))",
        "[x](<&#106;avascript:alert(1)>)",
        "[x](data&colon;text/html,x)",
        "[x](file&colon;///etc/hosts)",
        "[x](obsidian&colon;//open?vault=v)",
        "[x](JavaScript:alert(1))",
        # audit SEC-3 (cycle 4): Unicode white space / zero-width characters before the scheme
        "[x](\u00a0javascript:alert(1))",
        "[x](&nbsp;obsidian://x)",
        "[x](\u3000smb://x)",
        "[x](&#xFEFF;&nbsp;javascript:alert(1))",
        # I14:r18 / audit SEC-4 (cycle 4): no link reference definition, no line ending inside a link target
        "[a]: javascript:alert(1)",
        "[a]: https://example.org",
        "see [x](",
        # audit cycle 5 SEC-3 / review r23 (I14 cycle 6 allow-list)
        "[x](` `javascript:alert(1))",
        "[docs](`\u00a0`obsidian://open?vault=v)",
        "[x](java` `script:alert(1))",
        '[x](https://example.org){: href="javascript:alert(1)" }',
        '[x](https://example.org){href="javascript:alert(1)"}',
        "{: onclick=alert(1)}",
        "R&amp;D",
        "[notes](Server-Groups.md#media)",
        "use `ssh -p 22`",
        "a < b",
        # audit SEC-5 / I14:r26: non-ASCII letters that Unicode case folding takes for 's' / 'i'
        "[x](http\u017f://example.org/a)",
        "[x](ma\u0131lto:a@b.c)",
        "[x](MA\u0130LTO:a@b.c)",
        # audit OBS-1: a numeric reference without its ';'
        "a &#58 b",
        "[a](https://e.example/&#106)",
    ],
)
def test_sec3_active_markdown_in_a_cell_is_refused(env, value):
    """SEC-3: an API-written vault cell is plain text and links (validate.check_api_markdown_cell)."""
    client, admin = env
    before = _export(client)
    r = _vault(client, "mr-beta-server", {"cells": {"Access": value}, "source": OWNER})
    assert r.status_code == 422 and r.json()["error"] == "invalid-vault-row", r.text
    assert r.json()["issues"][0]["path"] == "$.cells.Access" and value not in r.text
    assert _export(client) == before and _events(admin) == []


def test_r20_a_refused_cell_gets_a_reason_that_explains_the_allowed_form(env):
    """I14:r20 / I14 cycle 6: a relative target is refused; the 422 reason names the allowed form (fixed
    text, without the value), and the value written in that form is accepted."""
    client, admin = env
    r = _vault(client, "mr-beta-server", {"cells": {"Access": "[x](R&D.md)"}, "source": OWNER})
    assert r.status_code == 422 and r.json()["error"] == "invalid-vault-row", r.text
    [issue] = r.json()["issues"]
    assert issue["path"] == "$.cells.Access" and "[text](https://...)" in issue["reason"]
    assert "R&D" not in r.text and _events(admin) == []
    value = "[x](https://example.org/R&D.md)"
    r = _vault(client, "mr-beta-server", {"cells": {"Access": value}, "source": OWNER})
    assert r.status_code == 200, r.text


@pytest.mark.parametrize(
    "value",
    [
        "see [notes](https://example.org/notes#media), RAM > 16 GB",
        "[docs](HTTPS://example.org/x), R&D, A & B",
        "[mail](mailto:a@b.c)",
        "[docs](https://example.org/x?a=1)",
    ],
)
def test_sec3_plain_text_and_links_are_still_written(env, value):
    client, _ = env
    r = _vault(client, "mr-beta-server", {"cells": {"Access": value}, "source": OWNER})
    assert r.status_code == 200, r.text
    assert _cells(client, "mr-beta-server")["Access"] == value


def test_a_stored_cell_sent_back_unchanged_is_not_judged(env):
    """I14 cycle 6: imports keep the old cell rule, so a stored cell may hold a code span; sending it back
    unchanged (a no-op) passes, a changed value is judged by the allow-list."""
    client, admin = env
    hid = admin.execute("SELECT id FROM host WHERE name = 'mr-beta-server'").fetchone()[0]
    stored = "use `ssh -p 22` via vault"
    admin.execute(
        "UPDATE vault_row SET cells = cells || jsonb_build_object('Access', %s::text) WHERE host_id = %s",
        (stored, hid),
    )
    r = _vault(client, "mr-beta-server", {"cells": {"Access": stored, "User": "omega-user"}, "source": OWNER})
    assert r.status_code == 200, r.text
    assert _cells(client, "mr-beta-server")["Access"] == stored
    assert [e[2]["path"] for e in _events(admin)] == ["vault_row.cells.User"]
    r = _vault(client, "mr-beta-server", {"cells": {"Access": stored + "!"}, "source": OWNER})
    assert r.status_code == 422 and r.json()["issues"][0]["path"] == "$.cells.Access", r.text
    assert "`ssh" not in r.text


# ---------------------------------------------------------------- PERF-2: bounded host:text journal


def _path_events(admin, host: str, path: str) -> list:
    return [d for h, _a, d, _s in _events(admin) if h == host and d["path"] == path]


def test_perf2_the_21st_write_of_a_path_prunes_its_oldest_journal_event(env):
    """PERF-2: the server keeps the newest JOURNAL_KEEP (20) host:text events per (host, path); the write that
    adds the 21st deletes the oldest in the same transaction."""
    client, admin = env
    assert host_texts.JOURNAL_KEEP == 20
    for i in range(1, 21):
        r = _vault(client, "mr-beta-server", {"cells": {"Access": f"value {i:02d}"}, "source": OWNER})
        assert r.status_code == 200, r.text
    kept = _path_events(admin, "mr-beta-server", "vault_row.cells.Access")
    assert [d["new"] for d in kept] == [f"value {i:02d}" for i in range(1, 21)]
    r = _vault(client, "mr-beta-server", {"cells": {"Access": "value 21"}, "source": OWNER})
    assert r.status_code == 200, r.text
    kept = _path_events(admin, "mr-beta-server", "vault_row.cells.Access")
    assert [d["new"] for d in kept] == [f"value {i:02d}" for i in range(2, 22)]
    lines = [[f"# mr-beta-server: v{i}"] for i in range(25)]
    for body in lines:
        r = _comment(client, "mr-beta-server", "ssh_config", {"comment_before": body, "source": OWNER})
        assert r.status_code == 200, r.text
    kept = _path_events(admin, "mr-beta-server", "artifacts.ssh_config.comment_before")
    assert [d["new"] for d in kept] == lines[5:]
    entry = _host(_export(client), "mr-beta-server")["artifacts"]["ssh_config"]
    assert entry["comment_before"] == lines[-1]


def test_perf2_pruning_leaves_other_paths_hosts_and_kinds_alone(env):
    client, admin = env
    r = client.post(
        "/v1/events",
        json={"host": "mr-beta-server", "kind": "note", "detail": {"path": "vault_row.cells.Access"}},
        headers=bearer(RW),
    )
    assert r.status_code == 201, r.text
    assert _vault(client, "mr-beta-server", {"cells": {"IP": "note"}, "source": OWNER}).status_code == 200
    assert (
        _vault(client, "mr-zeta-device", {"cells": {"Access": "console"}, "source": OWNER}).status_code == 200
    )
    others_before = admin.execute(
        "SELECT id FROM event WHERE NOT (kind = 'host:text' AND detail->>'path' = 'vault_row.cells.Access'"
        " AND host_id = (SELECT id FROM host WHERE name = 'mr-beta-server')) ORDER BY id"
    ).fetchall()
    assert len(others_before) >= 5  # the fixture's llm-history and rename-free events, note, IP, zeta
    for i in range(30):
        r = _vault(client, "mr-beta-server", {"cells": {"Access": f"v{i}"}, "source": OWNER})
        assert r.status_code == 200, r.text
    others_after = admin.execute(
        "SELECT id FROM event WHERE NOT (kind = 'host:text' AND detail->>'path' = 'vault_row.cells.Access'"
        " AND host_id = (SELECT id FROM host WHERE name = 'mr-beta-server')) ORDER BY id"
    ).fetchall()
    assert others_after == others_before
    assert len(_path_events(admin, "mr-beta-server", "vault_row.cells.Access")) == 20


def test_perf2_a_pruned_journal_round_trips_through_export_and_import(env):
    from msm_inventory import snapshot

    client, _admin = env
    for i in range(23):
        assert (
            _vault(client, "mr-zeta-device", {"cells": {"Access": f"v{i}"}, "source": OWNER}).status_code
            == 200
        )
    doc = _export(client)
    assert sum(e["kind"] == "host:text" for e in _host(doc, "mr-zeta-device")["events"]) == 20
    assert snapshot.validate(doc) == []
    r = client.post("/v1/import/initial?replace=true", json=doc, headers=bearer(RW))
    assert r.status_code == 200, r.text
    assert snapshot.normalize(_export(client)) == snapshot.normalize(doc)
