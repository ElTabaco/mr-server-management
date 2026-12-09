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


# ---------------------------------------------------------------- B11 rework: c1 token hygiene


BAD_TOKENS = [
    "omega-tok-" + "a" * 30 + "\r",  # CRLF env file
    "omega-tok-" + "b" * 20 + "\n" + "c" * 12,  # inner LF
    "omega-tok-" + "d" * 20 + "\r" + "e" * 12,  # inner CR
    "omega-tok-" + "f" * 30 + "\u20ac",  # not latin-1
    "omega-tok-" + "g" * 20 + " " + "h" * 12,  # whitespace
]


def _no_token_part(res, token):
    for part in (token, token.strip(), *[p for p in token.replace("\r", "\n").split() if len(p) > 6]):
        assert part not in res.stdout and part not in res.stderr


@pytest.mark.parametrize("token", BAD_TOKENS, ids=["cr", "lf", "inner-cr", "non-latin1", "space"])
def test_an_env_token_with_a_control_character_is_a_clean_exit_2(tmp_path, token):
    res = run_cli(tmp_path, ["list", "hosts"], env=_env(dead_url(), token))
    assert res.returncode == 2, res.stderr
    assert "token" in res.stderr.lower() and "Traceback" not in res.stderr
    _no_token_part(res, token)


@pytest.mark.parametrize("token", BAD_TOKENS[1:], ids=["lf", "inner-cr", "non-latin1", "space"])
def test_a_helper_token_with_a_control_character_is_a_clean_exit_2(tmp_path, token):
    helper = tmp_path / "helper.py"
    helper.write_text(f"import sys\nsys.stdout.write({token!r})\n", encoding="utf-8")
    res = run_cli(
        tmp_path,
        ["list", "groups"],
        env={"SERVER_MANAGEMENT_API_URL": dead_url()},
        config={"token_helper": str(helper)},
    )
    assert res.returncode == 2, res.stderr
    assert "Traceback" not in res.stderr
    _no_token_part(res, token)


def test_a_request_that_cannot_be_built_never_carries_the_token():
    from msm_inventory import client

    token = "omega-tok-" + "z" * 30 + "\r\n"
    c = client.Client(dead_url(), token)
    with pytest.raises(client.ApiError) as info:
        c.get("/export")
    text = str(info.value) + repr(info.value) + repr(info.value.body)
    assert "z" * 30 not in text
    assert info.value.__cause__ is None and info.value.__suppress_context__


def _dummy_package(tmp_path, monkeypatch, name, body):
    pkg = tmp_path / name
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "cmd.py").write_text(textwrap.dedent(body), encoding="utf-8")
    monkeypatch.syspath_prepend(str(tmp_path))
    monkeypatch.delitem(sys.modules, name, raising=False)
    monkeypatch.delitem(sys.modules, f"{name}.cmd", raising=False)
    return ("msm_inventory.commands", name)


def test_an_unexpected_exception_prints_only_its_type(tmp_path, monkeypatch, capsys):
    secret = "omega-" + "s" * 30
    packages = _dummy_package(
        tmp_path,
        monkeypatch,
        "omega_boom",
        f"""\
        def register(subparsers):
            p = subparsers.add_parser("boom")
            p.set_defaults(func=run)


        def run(ctx, args):
            raise RuntimeError({secret!r})
        """,
    )
    rc = cli.main(["boom"], packages=packages, environ={})
    captured = capsys.readouterr()
    assert rc == 1
    assert "RuntimeError" in captured.err and secret not in captured.err + captured.out
    assert "Traceback" not in captured.err


# ---------------------------------------------------------------- B11 rework: c2 stale signal


def _cache_config(tmp_path):
    from msm_inventory import offline

    state = tmp_path / "state"
    offline.save(str(state), EXPECTED)
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(state)}), encoding="utf-8")
    return {"MSM_CONFIG": str(cfg), **_env(dead_url(), RO)}


def test_a_command_that_does_not_opt_in_never_gets_the_cache(tmp_path, monkeypatch, capsys):
    packages = _dummy_package(
        tmp_path,
        monkeypatch,
        "omega_writer",
        """\
        def register(subparsers):
            p = subparsers.add_parser("touch-all")
            p.set_defaults(func=run)


        def run(ctx, args):
            ctx.snapshot()
            print("used a snapshot")
            return 0
        """,
    )
    environ = _cache_config(tmp_path)
    rc = cli.main(["touch-all"], packages=packages, environ=environ)
    captured = capsys.readouterr()
    assert rc == 4 and "used a snapshot" not in captured.out
    assert "offline" in captured.err.lower()


def test_ctx_stale_tells_a_command_the_snapshot_came_from_the_cache(tmp_path, capsys):
    import io

    environ = _cache_config(tmp_path)
    ctx = cli.Context(config.load(environ), environ, io.StringIO(), io.StringIO())
    assert ctx.stale is False
    doc = ctx.snapshot(allow_stale=True)
    assert doc["format"] == "msm-snapshot/2" and ctx.stale is True
    assert "STALE" in ctx.err.getvalue()


def test_export_out_refuses_a_stale_snapshot_unless_allowed(api, tmp_path):
    url, _ = api
    assert run_cli(tmp_path, ["list", "hosts"], env=_env(url, RO)).returncode == 0  # fills the cache
    out = tmp_path / "out" / "snap.json"
    out.parent.mkdir()
    dead = dead_url()
    res = run_cli(tmp_path, ["export", "--out", str(out)], env=_env(dead, RO))
    assert res.returncode == 4 and "STALE" in res.stderr and not out.exists()
    res = run_cli(tmp_path, ["export", "--out", str(out), "--allow-stale"], env=_env(dead, RO))
    assert res.returncode == 0, res.stderr
    assert "STALE" in res.stderr and json.loads(out.read_text(encoding="utf-8"))["format"] == "msm-snapshot/2"


# ---------------------------------------------------------------- B11 rework: c3 exit mapping


def test_export_out_onto_a_live_path_is_exit_97_and_the_file_is_untouched(api, tmp_path):
    url, _ = api
    target = tmp_path / "live" / "registry.yaml"
    target.parent.mkdir()
    target.write_text("untouched\n", encoding="utf-8")
    env = {**_env(url, RO), "MSM_EXTRA_LIVE_PATHS": str(target)}
    res = run_cli(tmp_path, ["export", "--out", str(target)], env=env)
    assert res.returncode == 97, res.stderr
    assert "Traceback" not in res.stderr
    assert target.read_text(encoding="utf-8") == "untouched\n"


def test_a_failed_cache_save_is_only_a_warning(api, tmp_path):
    url, _ = api
    state = tmp_path / "state"
    state.mkdir()
    (state / "cache").write_text("not a directory\n", encoding="utf-8")
    res = run_cli(tmp_path, ["list", "hosts", "--json"], env=_env(url, RO))
    assert res.returncode == 0, res.stderr
    assert sorted(r["name"] for r in json.loads(res.stdout)) == HOSTS
    assert "cache" in res.stderr.lower() and "Traceback" not in res.stderr


def test_a_malformed_cache_is_an_error_without_traceback(tmp_path):
    cache = tmp_path / "state" / "cache" / "snapshot.json"
    cache.parent.mkdir(parents=True)
    cache.write_text(json.dumps({"hosts": [{"no-name": 1}]}), encoding="utf-8")
    res = run_cli(tmp_path, ["list", "hosts"], env=_env(dead_url(), RO))
    assert res.returncode == 1, res.stderr
    assert "Traceback" not in res.stderr
