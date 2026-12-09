"""T61: inventory migration status | switch | unswitch --authorization TEXT (plan 1.8, 3 Unswitch; c3-a1).

    status    GET /v1/settings/migration.switched     -> `switched: true|false`
    switch    PUT /v1/settings/migration.switched     (false -> true; G14 step 8 only)
    unswitch  POST /v1/migration/unswitch {authorization}  (true -> false + event row; false -> no-op)

Every config and state_dir is under tmp; the API is the local test API.
"""

import json

import pytest
from cli_fixtures import RW, dead_url, running_api
from test_cli_write import AT, _files, run

AUTH = "owner said: undo the omega switch"


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _switched(admin) -> bool:
    return admin.execute("SELECT value FROM setting WHERE key = 'migration.switched'").fetchone()[0]


def _events(admin) -> list:
    return admin.execute(
        "SELECT host_id, detail FROM event WHERE kind = 'migration' AND action = 'unswitch' ORDER BY id"
    ).fetchall()


def test_status_switch_unswitch_round_trip(api, tmp_path):
    url, admin = api
    code, out, err = run(tmp_path, url, ["migration", "status"])
    assert (code, out.strip()) == (0, "switched: false"), err
    code, out, err = run(tmp_path, url, ["migration", "switch"])
    assert code == 0 and "switched: true" in out, err
    assert _switched(admin) is True
    assert run(tmp_path, url, ["migration", "status"])[1].strip() == "switched: true"
    code, out, err = run(tmp_path, url, ["migration", "unswitch", "--authorization", AUTH])
    assert code == 0 and "switched: false (changed)" in out, err
    assert _switched(admin) is False
    assert _events(admin) == [(None, {"authorization": AUTH})]
    code, out, err = run(tmp_path, url, ["migration", "unswitch", "--authorization", AUTH])
    assert code == 0 and "switched: false (already)" in out, err  # second unswitch: no-op
    assert len(_events(admin)) == 1


@pytest.mark.parametrize("args", [[], ["--authorization", ""], ["--authorization", "  \t "]])
def test_unswitch_needs_a_non_blank_authorization(api, tmp_path, args):
    url, admin = api
    assert run(tmp_path, url, ["migration", "switch"])[0] == 0
    code, _out, _err = run(tmp_path, url, ["migration", "unswitch", *args])
    assert code == 2
    assert _switched(admin) is True and _events(admin) == []


@pytest.mark.parametrize(
    "args",
    [["status"], ["switch"], ["unswitch", "--authorization", AUTH]],
    ids=["status", "switch", "unswitch"],
)
def test_offline_is_exit_4_and_the_token_is_never_printed(tmp_path, args):
    code, out, err = run(tmp_path, dead_url(), ["migration", *args])
    assert code == 4
    assert RW not in out + err


def test_no_command_prints_the_token(api, tmp_path):
    url, _admin = api
    for args in (["status"], ["switch"], ["unswitch", "--authorization", AUTH]):
        code, out, err = run(tmp_path, url, ["migration", *args])
        assert code == 0 and RW not in out + err


def test_after_unswitch_import_replace_succeeds(api, tmp_path, monkeypatch):
    """G12 retry path: switched -> `import --initial --replace` is refused; after unswitch it runs."""
    from msm_inventory import regen

    monkeypatch.setattr(regen, "after_write", lambda ctx, **kw: 0)
    url, admin = api
    files = _files(tmp_path)
    replace = ["import", "--initial", "--replace", "--import-at", AT, "--from-files", *files]
    assert run(tmp_path, url, ["migration", "switch"])[0] == 0
    code, _out, err = run(tmp_path, url, replace)
    assert code == 3 and "switched" in err
    assert run(tmp_path, url, ["migration", "unswitch", "--authorization", AUTH])[0] == 0
    code, _out, err = run(tmp_path, url, replace)
    assert code == 0, err
    assert admin.execute("SELECT count(*) FROM host").fetchone()[0] > 0


def test_switch_never_sets_false(api, tmp_path, monkeypatch):
    """`switch` only ever sends true (the true -> false path is unswitch alone)."""
    from msm_inventory import client

    url, _admin = api
    sent, real = [], client.Client.request

    def spy(self, method, path, body=None, query=None, headers=None):
        sent.append((method, path, json.dumps(body)))
        return real(self, method, path, body, query, headers)

    monkeypatch.setattr(client.Client, "request", spy)
    assert run(tmp_path, url, ["migration", "switch"])[0] == 0
    assert ("PUT", "/settings/migration.switched", json.dumps({"value": True})) in sent


def test_a_blank_authorization_is_refused_before_any_request(tmp_path):
    code, _out, err = run(tmp_path, dead_url(), ["migration", "unswitch", "--authorization", " . "])
    assert code == 2 and "blank" in err  # exit 2, not 4: nothing was sent
