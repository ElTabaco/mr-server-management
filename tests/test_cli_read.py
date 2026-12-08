"""T30: CLI core (plan 1.8, e3, e11, c3-a1) - config (MSM_CONFIG, no default paths), client (urllib, 5 s,
bearer), dispatcher auto-registering msm_inventory.commands.*, read commands list/get/export/mentions, offline
cache with STALE. The CLI is spawned only through run_tool(kind="cli") (tests/cli_fixtures.py); the
dispatcher's auto-registration is checked in-process with a dummy command package.
"""

import json
import sys
import textwrap

import pytest
from cli_fixtures import EXPECTED, RO, RW, dead_url, run_cli, running_api

from msm_inventory import cli, config

HOSTS = sorted(h["name"] for h in EXPECTED["hosts"])


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _env(url, token=RW):
    return {"SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": token}


def _no_token(res, *tokens):
    for token in (RW, RO, *tokens):
        assert token not in res.stdout and token not in res.stderr


# ---------------------------------------------------------------- config / usage (exit 2)


def test_no_url_is_exit_2(tmp_path):
    res = run_cli(tmp_path, ["list", "hosts"], env={"SERVER_MANAGEMENT_API_TOKEN": RW})
    assert res.returncode == 2 and "API URL" in res.stderr
    _no_token(res)


def test_no_token_source_is_exit_2(tmp_path):
    res = run_cli(tmp_path, ["list", "hosts"], config={"api_url": dead_url()})
    assert res.returncode == 2 and "token" in res.stderr.lower()


def test_unknown_or_bad_config_keys_are_exit_2(tmp_path):
    other = {"paths": {"other": str(tmp_path / "x")}}
    for bad in ({"api_urll": "http://x"}, {"allow_live_write": "yes"}, other, {"api_url": "ftp://x"}):
        res = run_cli(tmp_path, ["list", "hosts"], env=_env(dead_url()), config=bad)
        assert res.returncode == 2, bad
    res = run_cli(tmp_path, ["list", "hosts"], env=_env("file:///etc/passwd"))
    assert res.returncode == 2


def test_usage_errors_are_exit_2(tmp_path):
    assert run_cli(tmp_path, ["no-such-command"], env=_env(dead_url())).returncode == 2
    assert run_cli(tmp_path, ["list", "planets"], env=_env(dead_url())).returncode == 2


def test_config_load_has_no_default_path(monkeypatch):
    monkeypatch.delenv("MSM_CONFIG", raising=False)
    cfg = config.load({})
    assert cfg.api_url is None and cfg.state_dir is None and cfg.token_helper is None
    assert cfg.pre_switch_dir is None and cfg.allow_live_write is False and cfg.paths == {}


# ---------------------------------------------------------------- reads against the API


def test_list_hosts_text_and_json(api, tmp_path):
    url, _ = api
    res = run_cli(tmp_path, ["list", "hosts"], env=_env(url, RO))
    assert res.returncode == 0, res.stderr
    assert [line.split()[0] for line in res.stdout.splitlines()[1:]] == HOSTS
    res = run_cli(tmp_path, ["list", "hosts", "--json", "--group", "compute"], env=_env(url, RO))
    rows = json.loads(res.stdout)
    assert [r["name"] for r in rows] == ["mr-beta-server", "mr-delta-server"]
    assert {r["state"] for r in rows} == {"LOCKED"} and rows[0]["ip"] == "192.0.2.20"
    _no_token(res)


@pytest.mark.parametrize(
    ("what", "key", "expected"),
    [
        ("groups", "name", [g["name"] for g in EXPECTED["groups"]]),
        ("services", "name", [s["name"] for s in EXPECTED["services"]]),
        ("exceptions", "id", [e["id"] for e in EXPECTED["lock_exceptions"]]),
    ],
)
def test_list_other_resources(api, tmp_path, what, key, expected):
    url, _ = api
    res = run_cli(tmp_path, ["list", what, "--json"], env=_env(url, RO))
    assert res.returncode == 0, res.stderr
    assert sorted(r[key] for r in json.loads(res.stdout)) == sorted(expected)


def test_get_host_by_name_or_alias_and_unknown_is_exit_1(api, tmp_path):
    url, _ = api
    res = run_cli(tmp_path, ["get", "mr-beta"], env=_env(url, RO))
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["name"] == "mr-beta-server"
    res = run_cli(tmp_path, ["get", "mr-omega-box"], env=_env(url, RO))
    assert res.returncode == 1 and "not found" in res.stderr


def test_export_to_stdout_and_file(api, tmp_path):
    url, _ = api
    res = run_cli(tmp_path, ["export"], env=_env(url, RO))
    doc = json.loads(res.stdout)
    assert doc["format"] == "msm-snapshot/2" and sorted(h["name"] for h in doc["hosts"]) == HOSTS
    out = tmp_path / "out" / "snap.json"
    out.parent.mkdir()
    res = run_cli(tmp_path, ["export", "--out", str(out)], env=_env(url, RO))
    assert res.returncode == 0, res.stderr
    assert json.loads(out.read_text(encoding="utf-8")) == doc


def test_mentions_needs_the_rw_token(api, tmp_path):
    url, _ = api
    res = run_cli(tmp_path, ["mentions", "mr-alpha"], env=_env(url, RW))
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)
    res = run_cli(tmp_path, ["mentions", "mr-alpha"], env=_env(url, RO))
    assert res.returncode == 1 and "403" in res.stderr
    _no_token(res)


def test_a_wrong_token_is_an_error_without_echo(api, tmp_path):
    url, _ = api
    wrong = "wrong-token-" + "w" * 30
    res = run_cli(tmp_path, ["list", "hosts"], env=_env(url, wrong))
    assert res.returncode == 1 and "401" in res.stderr
    _no_token(res, wrong)


def test_token_from_the_token_helper(api, tmp_path):
    url, _ = api
    helper = tmp_path / "helper.py"
    helper.write_text(
        textwrap.dedent(
            f"""\
            import sys
            assert sys.argv[1:] == ["get", "SERVER_MANAGEMENT_API_TOKEN"]
            print({RO!r})
            """
        ),
        encoding="utf-8",
    )
    res = run_cli(
        tmp_path,
        ["list", "groups"],
        env={"SERVER_MANAGEMENT_API_URL": url},
        config={"token_helper": str(helper)},
    )
    assert res.returncode == 0, res.stderr
    _no_token(res)
    helper.write_text("import sys\nsys.exit(3)\n", encoding="utf-8")
    res = run_cli(
        tmp_path,
        ["list", "groups"],
        env={"SERVER_MANAGEMENT_API_URL": url},
        config={"token_helper": str(helper)},
    )
    assert res.returncode == 2 and "token" in res.stderr.lower()


# ---------------------------------------------------------------- offline (cache + STALE)


def test_offline_read_uses_the_cache_with_stale(api, tmp_path):
    url, _ = api
    assert run_cli(tmp_path, ["list", "hosts"], env=_env(url, RO)).returncode == 0  # fills the cache
    cache = tmp_path / "state" / "cache" / "snapshot.json"
    assert cache.exists() and (cache.stat().st_mode & 0o777) == 0o600
    dead = dead_url()
    res = run_cli(tmp_path, ["list", "hosts"], env=_env(dead, RO))
    assert res.returncode == 0, res.stderr
    assert "STALE" in res.stderr
    assert [line.split()[0] for line in res.stdout.splitlines()[1:]] == HOSTS
    res = run_cli(tmp_path, ["get", "mr-gamma-nas"], env=_env(dead, RO))
    assert res.returncode == 0 and json.loads(res.stdout)["name"] == "mr-gamma-nas" and "STALE" in res.stderr
    res = run_cli(tmp_path, ["export"], env=_env(dead, RO))
    assert res.returncode == 0 and json.loads(res.stdout)["format"] == "msm-snapshot/2"


def test_offline_without_cache_is_exit_4(tmp_path):
    res = run_cli(tmp_path, ["list", "hosts"], env=_env(dead_url(), RO))
    assert res.returncode == 4 and "offline" in res.stderr.lower()
    res = run_cli(tmp_path, ["mentions", "x"], env=_env(dead_url(), RW))
    assert res.returncode == 4


# ---------------------------------------------------------------- dispatcher


def test_a_dummy_commands_module_is_auto_registered(tmp_path, monkeypatch, capsys):
    pkg = tmp_path / "omega_cmds"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "hello.py").write_text(
        textwrap.dedent(
            """\
            def register(subparsers):
                p = subparsers.add_parser("hello", help="dummy")
                p.add_argument("who")
                p.set_defaults(func=run)


            def run(ctx, args):
                print("hello " + args.who)
                return 0
            """
        ),
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, "omega_cmds", raising=False)
    rc = cli.main(["hello", "omega"], packages=("msm_inventory.commands", "omega_cmds"), environ={})
    assert rc == 0 and capsys.readouterr().out == "hello omega\n"
    names = cli.command_names(packages=("msm_inventory.commands", "omega_cmds"))
    assert {"list", "get", "export", "mentions", "hello"} <= set(names)
