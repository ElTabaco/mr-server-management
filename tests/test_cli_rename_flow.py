"""T59B: CLI rename flow (plan 1.7 r11, c2-e1, A3).

    inventory rename OLD NEW [--alias A=B ...] [--secret-refs keep|rename]

sync first (else exit 4) -> API rename (one transaction) -> generate all --live with renames -> follow-ups
(API list + `### <old>` headings of the configured Server-Groups file with line numbers). Every lock dir,
artifact and state_dir is a tmp copy; ssh -G runs through run_tool kind ssh on a copy whose guard is a tmp
stub."""

import io
import json
import shutil
from pathlib import Path

import pytest
from cli_fixtures import RW, dead_url, running_api
from subproc import run_tool
from test_locksync import _http, _reconcile, _setup

from msm_inventory import cli
from msm_inventory.generators.ssh_guard import GUARD_PATH
from msm_inventory.parsers import lock_registry

ETA, ETA_ALIAS = "mr-eta-device", "mr-eta"
OMEGA, OMEGA_ALIAS = "mr-omega-device", "mr-omega"
DELTA, DELTA_NEW = "mr-delta-server", "mr-omega-box"


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _run(tmp: Path, url: str, args: list[str], paths: dict, live: bool = True):
    cfg = tmp / "config.json"
    body = {"state_dir": str(tmp / "state"), "paths": paths, "allow_live_write": live}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _ready(tmp: Path, url: str) -> dict:
    paths = _setup(tmp)
    assert _run(tmp, url, ["generate", "all", "--live", "--adopt"], paths)[0] == 0
    _reconcile(tmp, url, paths)
    return paths


def _text(paths: dict, key: str) -> str:
    if key in ("registry.yaml", "audit.log"):
        return (Path(paths["lock_dir"]) / key).read_text(encoding="utf-8")
    return Path(paths[key]).read_text(encoding="utf-8")


def _registry(paths: dict):
    return lock_registry.parse(_text(paths, "registry.yaml"))


def _ssh_g(tmp: Path, paths: dict, alias: str) -> str:
    if shutil.which("ssh") is None:
        pytest.fail("ssh missing")
    stub = tmp / "server-lock-stub"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o700)
    conf = tmp / "ssh-copy.conf"
    text = _text(paths, "ssh_config")
    assert text.count(GUARD_PATH) == 1
    conf.write_text(text.replace(GUARD_PATH, str(stub)), encoding="utf-8")
    conf.chmod(0o600)
    res = run_tool("ssh", ["ssh", "-G", "-F", str(conf), alias], {}, tmp)
    assert res.returncode == 0, res.stderr
    return res.stdout.lower()


def _host_lines(text: str) -> list[list[str]]:
    return [line.split()[1:] for line in text.splitlines() if line.startswith("Host ")]


def test_a_renamed_host_answers_only_to_its_new_names_in_every_artifact(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    args = ["rename", ETA, OMEGA, "--alias", f"{ETA_ALIAS}={OMEGA_ALIAS}", "--secret-refs", "keep"]
    code, out, err = _run(tmp_path, url, args, paths)
    assert code == 0, err
    hosts = _host_lines(_text(paths, "ssh_config"))
    assert [OMEGA, OMEGA_ALIAS, "192.0.2.50"] in hosts
    assert not any(ETA in h or ETA_ALIAS in h for h in hosts)
    ssh = _text(paths, "ssh_config")
    assert f"HostKeyAlias {OMEGA}" in ssh and f"HostKeyAlias {ETA}" not in ssh
    sudo = _text(paths, "ssh_sudo")
    assert f'("{OMEGA}", "{OMEGA_ALIAS}", "192.0.2.50")' in sudo and f'"{ETA}"' not in sudo
    reg = {h["name"]: h for h in _registry(paths).hosts}
    assert ETA not in reg and reg[OMEGA]["state"] == "LOCKED" and reg[OMEGA]["aliases"] == [OMEGA_ALIAS]
    md = _text(paths, "server_groups")
    assert f"| {OMEGA} |" in md and f"| {ETA} |" not in md
    assert f"line {md.splitlines().index(f'### {ETA}') + 1}" in out  # the owner's prose heading: a follow-up
    assert f"hostkeyalias {OMEGA}" in _ssh_g(tmp_path, paths, OMEGA_ALIAS)
    old = _ssh_g(tmp_path, paths, ETA_ALIAS)
    assert (
        "hostkeyalias" not in old and f"hostname {ETA_ALIAS}" in old
    )  # no Host block: OpenSSH defaults only


def test_exceptions_follow_the_renamed_host_and_a_recycled_name_inherits_nothing(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    before = {e["id"]: e for e in _registry(paths).exceptions}
    assert DELTA in json.dumps(before["example-review"]) and DELTA in json.dumps(before["example-inference"])
    code, _out, err = _run(tmp_path, url, ["rename", DELTA, DELTA_NEW, "--secret-refs", "keep"], paths)
    assert code == 0, err
    after = {e["id"]: e for e in _registry(paths).exceptions}
    for exc_id in ("example-review", "example-inference"):
        assert DELTA_NEW in json.dumps(after[exc_id]) and DELTA not in json.dumps(after[exc_id]), exc_id
    # (c) a new host with the old name
    body = {"name": DELTA, "group": "lab", "access": [{"protocol": "ssh", "port": 22}]}
    _http(url, "POST", "/hosts", body)
    code, _out, err = _run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    reg = {h["name"]: h for h in _registry(paths).hosts}
    assert reg[DELTA]["state"] == "LOCKED"
    fields = {"name", "aliases", "ip", "group", "state", "unlocked_for", "unlocked_by_text", "unlocked_at"}
    assert set(reg[DELTA]) <= fields  # no extra lock keys of the old host
    assert not reg[DELTA].get("aliases") and reg[DELTA].get("unlocked_for") is None
    assert not any(DELTA in json.dumps(e) for e in _registry(paths).exceptions)
    ssh = _text(paths, "ssh_config")
    block = ssh[ssh.index(f"Host {DELTA}") :].split("\n\n")[0]
    assert "HostKeyAlias" not in block and "IdentityFile" not in block and "192.0.2.21" not in block
    sudo = _text(paths, "ssh_sudo")
    assert f'"{DELTA}"' not in sudo


def test_secret_refs_are_required_when_a_ref_holds_an_old_token(api, tmp_path):
    url, admin = api
    paths = _ready(tmp_path, url)
    before = {k: _text(paths, k) for k in ("ssh_config", "ssh_sudo", "registry.yaml")}
    code, _out, err = _run(
        tmp_path, url, ["rename", ETA, OMEGA, "--alias", f"{ETA_ALIAS}={OMEGA_ALIAS}"], paths
    )
    assert code == 2, err
    assert "--secret-refs" in err
    assert admin.execute("SELECT count(*) FROM host WHERE name = %s", (ETA,)).fetchone()[0] == 1
    assert {k: _text(paths, k) for k in before} == before


def test_an_unlocked_host_is_exit_3(api, tmp_path):
    url, admin = api
    paths = _ready(tmp_path, url)
    code, _out, err = _run(tmp_path, url, ["rename", "mr-alpha-server", "mr-alpha-box"], paths)
    assert code == 3 and "relock-first" in err
    assert admin.execute("SELECT count(*) FROM host WHERE name = 'mr-alpha-server'").fetchone()[0] == 1


def test_offline_is_exit_4_and_nothing_changes(tmp_path):
    paths = _setup(tmp_path)
    before = {k: _text(paths, k) for k in ("ssh_config", "ssh_sudo", "registry.yaml", "server_groups")}
    code, _out, _err = _run(tmp_path, dead_url(), ["rename", ETA, OMEGA, "--secret-refs", "keep"], paths)
    assert code == 4
    assert {k: _text(paths, k) for k in before} == before


def test_a_bad_alias_argument_is_a_usage_error(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    assert _run(tmp_path, url, ["rename", ETA, OMEGA, "--alias", "no-equals-sign"], paths)[0] == 2


# ---------------------------------------------------------------- B14:h2 pending rename


def _pending_rename(tmp: Path) -> Path:
    return tmp / "state" / "pending-rename.json"


def test_b14_h2_a_rename_whose_answer_is_lost_is_finished_by_the_next_sync(api, tmp_path, monkeypatch):
    url, _admin = api
    paths = _ready(tmp_path, url)
    from msm_inventory import client as api_client

    real = api_client.Client.request

    def lost(self, method, path, body=None, query=None, headers=None):
        answer = real(self, method, path, body, query=query, headers=headers)
        if path.endswith("/rename"):
            raise api_client.Offline("answer lost")
        return answer

    monkeypatch.setattr(api_client.Client, "request", lost)
    args = ["rename", ETA, OMEGA, "--alias", f"{ETA_ALIAS}={OMEGA_ALIAS}", "--secret-refs", "keep"]
    code, _out, err = _run(tmp_path, url, args, paths)
    assert code == 4, err
    pend = _pending_rename(tmp_path)
    assert pend.exists() and oct(pend.stat().st_mode & 0o777) == "0o600"
    monkeypatch.setattr(api_client.Client, "request", real)
    code, out, err = _run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "rename: completed" in out
    reg = {h["name"] for h in _registry(paths).hosts}
    assert OMEGA in reg and ETA not in reg
    assert not pend.exists()


def test_b14_h2_a_refused_rename_leaves_no_pending_state(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    code, _out, _err = _run(tmp_path, url, ["rename", ETA, "mr-alpha-server"], paths)  # name taken -> 409
    assert code == 3
    assert not _pending_rename(tmp_path).exists()


def test_b14_h2_a_pending_rename_that_never_happened_is_dropped(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    pend = _pending_rename(tmp_path)
    pend.parent.mkdir(exist_ok=True)
    pend.write_text(json.dumps({"old": ETA, "new": OMEGA, "aliases": {}}), encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "rename: dropped" in out and not pend.exists()
    assert ETA in {h["name"] for h in _registry(paths).hosts}
