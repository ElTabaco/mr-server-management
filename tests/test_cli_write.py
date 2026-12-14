"""T31: CLI write commands (plan 1.8, A1) - create, set (--source required), service add|set|delete,
import --initial --from-files (--dry-run --out, --replace), diff --from-files (exit 1 + paths). Every
successful write calls msm_inventory.regen.after_write exactly once (spy; the real regeneration is T32).

Most tests run cli.main in-process (the spy needs the process); one test spawns cli/inventory through
run_tool kind cli. The source files are copies of the T58B fixtures under tmp (never a live path).
"""

import io
import json
import shutil
from pathlib import Path

import factories as f
import pytest
from cli_fixtures import EXPECTED, RW, _Api, dead_url, run_cli, running_api

from msm_inventory import cli, regen

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
AT = DATASET["import_at"]


@pytest.fixture
def empty_api(fresh_db):
    with f.migrated(fresh_db) as admin, _Api(fresh_db) as server:
        yield server.url, admin


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


@pytest.fixture
def calls(monkeypatch):
    seen = []
    monkeypatch.setattr(regen, "after_write", lambda ctx, **kw: seen.append(kw))
    return seen


def _files(tmp: Path) -> list[str]:
    src = tmp / "src"
    (src / "lock").mkdir(parents=True)
    for name in ("ssh_config", "ssh-sudo", "servers.yaml", "Server-Groups.md"):
        shutil.copy(FIX / name, src / name)
    for name in ("registry.yaml", "audit.log"):
        shutil.copy(FIX / name, src / "lock" / name)
    return [
        f"ssh_config={src / 'ssh_config'}",
        f"ssh_sudo={src / 'ssh-sudo'}",
        f"lock_dir={src / 'lock'}",
        f"llm_registry={src / 'servers.yaml'}",
        f"server_groups={src / 'Server-Groups.md'}",
    ]


def run(tmp: Path, url: str, args: list[str], token: str = RW, config: dict | None = None):
    cfg = tmp / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(tmp / "state"), **(config or {})}), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": token}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _catalogue_free(doc: dict) -> dict:
    """The entity-type catalogue is the migration seed, not an import fact (T24B-FFIX-1)."""
    return {k: v for k, v in doc.items() if k != "entity_types"}


def _export(tmp, url) -> dict:
    code, out, err = run(tmp, url, ["export"])
    assert code == 0, err
    return json.loads(out)


# ---------------------------------------------------------------- import / diff


def test_import_initial_from_the_fixture_files_equals_the_expected_snapshot(empty_api, tmp_path, calls):
    url, _ = empty_api
    files = _files(tmp_path)
    code, out, err = run(tmp_path, url, ["import", "--initial", "--import-at", AT, "--from-files", *files])
    assert code == 0, err
    assert _catalogue_free(_export(tmp_path, url)) == _catalogue_free(EXPECTED)
    assert len(calls) == 1
    code, out, err = run(tmp_path, url, ["diff", "--from-files", *files])
    assert (code, out.strip()) == (0, ""), err
    code, out, err = run(
        tmp_path, url, ["set", "mr-beta-server", "role=gpu-box", "--source", "owner:2026-02-01"]
    )
    assert code == 0, err
    assert len(calls) == 2
    code, out, err = run(tmp_path, url, ["diff", "--from-files", *files])
    assert code == 1
    assert "$.hosts[mr-beta-server].role" in out.split()
    assert len(calls) == 2  # diff is no write


def test_dry_run_writes_the_snapshot_file_and_nothing_else(empty_api, tmp_path, calls):
    url, admin = empty_api
    snap = tmp_path / "out" / "snap.json"
    snap.parent.mkdir()
    args = ["import", "--initial", "--dry-run", "--out", str(snap), "--import-at", AT, "--from-files"]
    code, out, err = run(tmp_path, url, [*args, *_files(tmp_path)])
    assert code == 0, err
    assert json.loads(snap.read_text(encoding="utf-8")) == EXPECTED
    assert "conflicts: 0" in out
    assert admin.execute("SELECT count(*) FROM host").fetchone()[0] == 0
    assert calls == []


def test_a_second_import_is_refused_unless_replace(api, tmp_path, calls):
    url, admin = api
    files = _files(tmp_path)
    code, _out, err = run(tmp_path, url, ["import", "--initial", "--import-at", AT, "--from-files", *files])
    assert code == 3 and "not-empty" in err
    assert calls == []
    code, _out, err = run(
        tmp_path, url, ["import", "--initial", "--replace", "--import-at", AT, "--from-files", *files]
    )
    assert code == 0, err
    assert len(calls) == 1


def test_from_files_needs_all_five_sources(empty_api, tmp_path, calls):
    url, _ = empty_api
    files = _files(tmp_path)
    code, _out, err = run(tmp_path, url, ["import", "--initial", "--from-files", *files[:4]])
    assert code == 2 and "server_groups" in err
    code, _out, err = run(tmp_path, url, ["diff", "--from-files", "nope=/x", *files])
    assert code == 2
    assert calls == []


def test_dry_run_without_out_and_out_without_dry_run_are_usage_errors(empty_api, tmp_path):
    url, _ = empty_api
    files = _files(tmp_path)
    assert (
        run(
            tmp_path, url, ["import", "--initial", "--out", str(tmp_path / "x.json"), "--from-files", *files]
        )[0]
        == 2
    )
    assert run(tmp_path, url, ["import", "--from-files", *files])[0] == 2  # --initial is mandatory


# ---------------------------------------------------------------- create / set / service


def test_set_requires_a_source(api, tmp_path, calls):
    url, _ = api
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", "role=x"])
    assert code == 2  # argparse: --source is required
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", "role=x", "--source", "nokind"])
    assert code == 2
    assert calls == []


def test_set_writes_the_value_with_its_source(api, tmp_path, calls):
    url, _ = api
    args = ["set", "mr-beta-server", "role=gpu-box", "attributes.rack=r2", "--source", "owner:2026-02-01"]
    code, _out, err = run(tmp_path, url, args)
    assert code == 0, err
    host = next(h for h in _export(tmp_path, url)["hosts"] if h["name"] == "mr-beta-server")
    assert host["role"] == "gpu-box" and host["attributes"]["rack"] == "r2"
    assert host["sources"]["role"]["kind"] == "owner" and host["sources"]["role"]["ref"] == "owner:2026-02-01"
    assert host["sources"]["attributes.rack"]["kind"] == "owner"
    assert len(calls) == 1


def test_set_from_a_file_and_failures_do_not_regenerate(api, tmp_path, calls):
    url, _ = api
    doc = tmp_path / "doc.json"
    doc.write_text(json.dumps({"status": "active", "is_container_host": False}), encoding="utf-8")
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", "--file", str(doc), "--source", "owner:x"])
    assert code == 0, err
    code, _out, _err = run(tmp_path, url, ["set", "no-such-box", "role=x", "--source", "owner:x"])
    assert code == 1
    code, _out, _err = run(tmp_path, url, ["set", "mr-beta-server", "lock=x", "--source", "owner:x"])
    assert code == 1  # 422 from the API
    assert len(calls) == 1


# ---------------------------------------------------------------- issue #14: vault_row cells / comment_before


def _ex_host(tmp, url, name) -> dict:
    return next(h for h in _export(tmp, url)["hosts"] if h["name"] == name)


def test_set_writes_vault_cells_as_text_with_the_source(api, tmp_path, calls):
    url, admin = api
    args = [
        "set",
        "mr-beta-server",
        "vault_row.cells.Role/Status=LLM inference, model B",
        "vault_row.cells.Access=8080",
        "--source",
        "owner:2026-12-13",
    ]
    code, out, err = run(tmp_path, url, args)
    assert code == 0, err
    cells = _ex_host(tmp_path, url, "mr-beta-server")["vault_row"]["cells"]
    assert cells == {"Role/Status": "LLM inference, model B", "Access": "8080"}  # text, not a JSON scalar
    assert "vault_row.cells.Role/Status" in out
    rows = admin.execute("SELECT source FROM event WHERE kind = 'host:text'").fetchall()
    assert [r[0] for r in rows] == ["owner:2026-12-13", "owner:2026-12-13"]
    assert len(calls) == 1
    code, _out, err = run(
        tmp_path, url, ["set", "mr-beta", "vault_row.cells.Access=null", "--source", "owner:2026-12-13"]
    )
    assert code == 0, err
    assert _ex_host(tmp_path, url, "mr-beta-server")["vault_row"]["cells"] == {
        "Role/Status": "LLM inference, model B"
    }
    assert len(calls) == 2


def test_set_writes_an_artifact_comment(api, tmp_path, calls):
    url, _ = api
    src = ["--source", "owner:2026-12-13"]
    key = "artifacts.ssh_config.comment_before"
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", f"{key}=# mr-beta-server: model B", *src])
    assert code == 0, err
    assert _ex_host(tmp_path, url, "mr-beta-server")["artifacts"]["ssh_config"]["comment_before"] == [
        "# mr-beta-server: model B"
    ]
    lines = json.dumps(["# mr-beta-server: model B", "# key auth only"])
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", f"{key}={lines}", *src])
    assert code == 0, err
    assert _ex_host(tmp_path, url, "mr-beta-server")["artifacts"]["ssh_config"]["comment_before"] == [
        "# mr-beta-server: model B",
        "# key auth only",
    ]
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", f"{key}=[]", *src])
    assert code == 0, err
    assert _ex_host(tmp_path, url, "mr-beta-server")["artifacts"]["ssh_config"]["comment_before"] == []
    assert len(calls) == 3


def test_set_text_keys_are_refused_when_mixed_or_bad(api, tmp_path, calls):
    url, admin = api
    src = ["--source", "owner:2026-12-13"]
    before = _export(tmp_path, url)
    mixed = ["set", "mr-beta-server", "role=x", "vault_row.cells.Access=y", *src]
    assert run(tmp_path, url, mixed)[0] == 2
    two = [
        "set",
        "mr-beta-server",
        "artifacts.ssh_config.comment_before=# mr-beta x",
        "artifacts.ssh_sudo.comment_before=# y",
        *src,
    ]
    assert run(tmp_path, url, two)[0] == 2
    cells_and_comment = [
        "set",
        "mr-beta-server",
        "vault_row.cells.Access=y",
        "artifacts.ssh_sudo.comment_before=# y",
        *src,
    ]
    assert run(tmp_path, url, cells_and_comment)[0] == 2
    for bad in ("vault_row.cells.=x", "vault_row.Access=x", "artifacts.ssh_config.names=x", "artifacts.=x"):
        assert run(tmp_path, url, ["set", "mr-beta-server", bad, *src])[0] == 2, bad
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", "vault_row.cells.Bogus=x", *src])
    assert code == 1 and "invalid-vault-row" in err
    code, _out, err = run(
        tmp_path, url, ["set", "mr-beta-server", "artifacts.ssh_config.comment_before=# not the host", *src]
    )
    assert code == 1 and "invalid-artifact-entry" in err
    assert run(tmp_path, url, ["set", "mr-beta-server", "vault_row.cells.Access=y"])[0] == 2  # no --source
    assert _export(tmp_path, url) == before
    assert admin.execute("SELECT count(*) FROM event WHERE kind = 'host:text'").fetchone()[0] == 0
    assert calls == []


@pytest.mark.parametrize(
    "pairs",
    [
        ["artifacts.ssh_config.comment_before="],  # e.g. an unset shell variable: never clears silently
        ["vault_row.cells.Access=a", "vault_row.cells.Access=b"],
        ["artifacts.ssh_config.comment_before=# mr-beta a", "artifacts.ssh_config.comment_before=# mr-beta"],
        ["role=a", "role=b"],
        ["attributes.rack=a", "attributes.rack=b"],
    ],
    ids=["empty-comment", "cell-twice", "comment-twice", "field-twice", "attribute-twice"],
)
def test_set_refuses_an_empty_comment_value_and_a_key_given_twice(api, tmp_path, calls, pairs):
    """I14:r4 / REL-4: `comment_before=` is a usage error (exit 2; `[]` clears), and a key given twice is a
    usage error instead of last-wins."""
    url, admin = api
    before = _export(tmp_path, url)
    code, _out, err = run(tmp_path, url, ["set", "mr-beta-server", *pairs, "--source", "owner:2026-12-13"])
    assert code == 2, err
    if pairs[0].endswith("="):
        assert "[]" in err
    else:
        assert "twice" in err
        assert pairs[0].partition("=")[0] in err  # I14:r12: the message names the key
    assert _export(tmp_path, url) == before
    assert calls == []


@pytest.mark.parametrize(
    ("argv", "key"),
    [
        (["service", "add", "alpha-api", "kind=http-endpoint", "port=1", "port=2"], "port"),
        (
            ["service", "add", "alpha-api", "kind=http-endpoint", "attributes.a=1", "attributes.a=2"],
            "attributes.a",
        ),
        (["service", "set", "example-api", "port=1", "port=2", "--source", "owner:x"], "port"),
        (
            ["service", "set", "example-api", "attributes.a=1", "attributes.a=2", "--source", "owner:x"],
            "attributes.a",
        ),
    ],
    ids=["add-field", "add-attribute", "set-field", "set-attribute"],
)
def test_service_refuses_a_key_given_twice(api, tmp_path, calls, argv, key):
    """I14:r11 (b): `inventory service add|set` share _fields, so a key given twice is exit 2 there too."""
    url, _ = api
    before = _export(tmp_path, url)
    code, _out, err = run(tmp_path, url, argv)
    assert code == 2, err
    assert "twice" in err and key in err
    assert _export(tmp_path, url) == before
    assert calls == []


@pytest.mark.parametrize(
    ("command", "doc", "pair", "key"),
    [
        (["set", "mr-beta-server"], {"role": "a"}, "role=b", "role"),
        (["set", "mr-beta-server"], {"attributes": {"rack": "a"}}, "attributes.rack=b", "attributes.rack"),
        (["service", "add", "alpha-api"], {"kind": "http-endpoint", "port": 1}, "port=2", "port"),
        (["service", "set", "example-api"], {"port": 1}, "port=2", "port"),
    ],
    ids=["set-field", "set-attribute", "service-add", "service-set"],
)
def test_a_key_in_the_file_and_as_a_pair_is_given_twice(api, tmp_path, calls, command, doc, pair, key):
    """I14:r12: a key in --file and the same key as a key=value pair is a usage error, never last-wins."""
    url, _ = api
    path = tmp_path / "fields.json"
    path.write_text(json.dumps(doc), encoding="utf-8")
    before = _export(tmp_path, url)
    code, _out, err = run(tmp_path, url, [*command, pair, "--file", str(path), "--source", "owner:x"])
    assert code == 2, err
    assert "twice" in err and key in err
    assert _export(tmp_path, url) == before
    assert calls == []


def test_create_a_host_from_a_file(api, tmp_path, calls):
    url, _ = api
    doc = tmp_path / "host.json"
    doc.write_text(
        json.dumps({"group": "lab", "access": [{"protocol": "ssh", "port": 22}]}), encoding="utf-8"
    )
    code, _out, err = run(tmp_path, url, ["create", "omega-box", "--file", str(doc)])
    assert code == 0, err
    assert "omega-box" in [h["name"] for h in _export(tmp_path, url)["hosts"]]
    code, _out, err = run(tmp_path, url, ["create", "omega-box", "--file", str(doc)])
    assert code == 3  # 409 name-taken
    assert len(calls) == 1


def test_service_add_set_delete(api, tmp_path, calls):
    url, _ = api
    code, _out, err = run(
        tmp_path,
        url,
        ["service", "add", "alpha-api", "kind=http-endpoint", "port=8080", "--source", "owner:x"],
    )
    assert code == 0, err
    code, _out, err = run(tmp_path, url, ["service", "set", "alpha-api", "port=9090", "--source", "owner:y"])
    assert code == 0, err
    svc = next(s for s in _export(tmp_path, url)["services"] if s["name"] == "alpha-api")
    assert svc["port"] == 9090 and svc["kind"] == "http-endpoint"
    assert svc["sources"]["port"]["ref"] == "owner:y"
    code, _out, err = run(tmp_path, url, ["service", "set", "alpha-api", "port=1"])
    assert code == 2  # --source required
    code, _out, err = run(tmp_path, url, ["service", "delete", "alpha-api"])
    assert code == 0, err
    assert "alpha-api" not in [s["name"] for s in _export(tmp_path, url)["services"]]
    code, _out, _err = run(tmp_path, url, ["service", "delete", "alpha-api"])
    assert code == 1
    assert len(calls) == 3


def test_writes_offline_are_exit_4(tmp_path, calls):
    code, _out, err = run(tmp_path, dead_url(), ["set", "mr-beta-server", "role=x", "--source", "owner:x"])
    assert code == 4
    assert calls == []


def test_regen_stub_reports_without_writing(tmp_path, capsys):
    from msm_inventory import config

    ctx = cli.Context(config.load({}), {}, io.StringIO(), io.StringIO())
    assert regen.after_write(ctx) == 0  # T32: after_write returns an exit code
    assert "not regenerated" in ctx.err.getvalue()


def test_the_real_cli_imports_and_diffs(empty_api, tmp_path):
    url, _ = empty_api
    env = {"SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    files = _files(tmp_path)
    res = run_cli(tmp_path, ["import", "--initial", "--import-at", AT, "--from-files", *files], env=env)
    assert res.returncode == 0, res.stderr
    assert "not regenerated (allow_live_write=false)" in res.stderr
    res = run_cli(tmp_path, ["diff", "--from-files", *files], env=env)
    assert res.returncode == 0, res.stderr
    assert RW not in res.stdout + res.stderr


# ---------------------------------------------------------------- B12:w1 diff provenance filter


@pytest.mark.parametrize(
    "path",
    [
        "$.hosts[db.sources].role",
        "$.hosts[mr-beta-server].attributes.sources_dir",
        "$.services[api.sources-x].port",
        "$.hosts[x.sources].aliases[0]",
        "$.hosts[mr-beta-server].attributes.sources",
    ],
)
def test_diff_reports_drift_of_names_and_keys_that_contain_sources(tmp_path, monkeypatch, path):
    from msm_inventory import client as api_client
    from msm_inventory.commands import write

    monkeypatch.setattr(write, "_build", lambda ctx, args: ({}, None))
    answer = {"drift": [{"path": path, "change": "changed"}]}
    monkeypatch.setattr(api_client.Client, "request", lambda self, *a, **k: answer)
    code, out, _err = run(tmp_path, "http://127.0.0.1:9", ["diff", "--from-files", "x=/y"])
    assert (code, out.split()) == (1, [path, "changed"])


@pytest.mark.parametrize(
    "path",
    [
        "$.hosts[mr-beta-server].sources.role",
        "$.services[a.sources].sources",
        "$.hosts[a].interfaces[0].sources.ip",
    ],
)
def test_diff_still_ignores_the_provenance_key(tmp_path, monkeypatch, path):
    from msm_inventory import client as api_client
    from msm_inventory.commands import write

    monkeypatch.setattr(write, "_build", lambda ctx, args: ({}, None))
    answer = {"drift": [{"path": path, "change": "changed"}]}
    monkeypatch.setattr(api_client.Client, "request", lambda self, *a, **k: answer)
    assert run(tmp_path, "http://127.0.0.1:9", ["diff", "--from-files", "x=/y"])[:2] == (0, "")


@pytest.mark.parametrize("answer", [{}, {"drift": "x"}, None, {"drift": [{"change": "added"}]}])
def test_diff_without_a_drift_list_is_an_error(tmp_path, monkeypatch, answer):
    from msm_inventory import client as api_client
    from msm_inventory.commands import write

    monkeypatch.setattr(write, "_build", lambda ctx, args: ({}, None))
    monkeypatch.setattr(api_client.Client, "request", lambda self, *a, **k: answer)
    assert run(tmp_path, "http://127.0.0.1:9", ["diff", "--from-files", "x=/y"])[0] == 1
