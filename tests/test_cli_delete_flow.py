"""T59A: CLI delete flow (plan 1.7 r10, D11, A3, c2-e2, c3-a1).

    inventory delete HOST [--force]

sync first (else exit 4) -> pending-purge.json (0600; name, aliases, former names) -> API DELETE
[?force=true] -> rule 10 steps 4-7 (locksync.complete_purge: audit.log purge under the flock + cursor, queue
drop, generate all with allowed_removals, backups/cache purge, API + local mention scan) ->
pending-purge.json removed. The pre-switch copy is never touched. Every lock dir, artifact, state_dir
and pre-switch dir is a tmp copy."""

import hashlib
import io
import json
import os
import stat
from pathlib import Path

import pytest
from cli_fixtures import RW, dead_url, running_api
from test_locksync import _append, _http, _reconcile, _setup

from msm_inventory import cli, locksync
from msm_inventory.parsers import lock_registry

DELTA = "mr-delta-server"
TERMS = (DELTA, "mr-delta", "delta-server")
ARTS = ("ssh_config", "ssh_sudo", "llm_registry", "server_groups")


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _run(tmp: Path, url: str, args: list[str], paths: dict, **extra):
    cfg = tmp / "config.json"
    body = {"state_dir": str(tmp / "state"), "paths": paths, "allow_live_write": True, **extra}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _ready(tmp: Path, url: str) -> dict:
    """Switched-over tmp copies: adopted artifacts, an audit cursor, the owner's prose of DELTA removed."""
    paths = _setup(tmp)
    assert _run(tmp, url, ["generate", "all", "--live", "--adopt"], paths)[0] == 0
    md = Path(paths["server_groups"])
    text = md.read_text(encoding="utf-8")
    start = text.index(f"### {DELTA}\n")
    end = text.find("\n### ", start + 1)
    end = len(text) if end < 0 else end + 1
    md.write_text(text[:start] + text[end:], encoding="utf-8")  # the owner removes the hand-written prose
    assert _run(tmp, url, ["generate", "all", "--live", "--adopt"], paths)[0] == 0
    _reconcile(tmp, url, paths)
    return paths


def _local_files(tmp: Path, paths: dict) -> dict:
    out = {}
    for key in ARTS:
        out[key] = Path(paths[key]).read_bytes()
    for name in ("registry.yaml", "audit.log"):
        out[name] = (Path(paths["lock_dir"]) / name).read_bytes()
    return out


def _mentions(url: str, term: str) -> list:
    return _http(url, "GET", f"/mentions?term={term}")


def _no_trace(tmp: Path, url: str, paths: dict) -> None:
    for t in TERMS:
        assert _mentions(url, t) == [], t
    files = _local_files(tmp, paths)
    for key, data in files.items():
        for t in TERMS:
            assert t.encode() not in data, (key, t)
    reg = lock_registry.parse(files["registry.yaml"].decode("utf-8"))
    assert DELTA not in [h["name"] for h in reg.hosts]
    from test_locksync import _ctx_paths

    assert locksync.local_mentions(_ctx_paths(tmp, paths), list(TERMS)) == 0


def test_force_delete_purges_every_local_trace_and_two_syncs_bring_nothing_back(api, tmp_path):
    url, admin = api
    paths = _ready(tmp_path, url)
    _append(paths, {"ts": "2026-12-08T05:00:00Z", "action": "relock", "host": "mr-delta", "by": "omega"})
    assert _run(tmp_path, dead_url(), ["lock", "relock", DELTA], paths)[0] == 0  # a queued relock of it
    cache = tmp_path / "state" / "cache" / "snapshot.json"
    backups = tmp_path / "state" / "backups"
    code, out, err = _run(tmp_path, url, ["delete", DELTA, "--force"], paths)
    assert code == 0, err
    assert "deleted" in out
    assert not (tmp_path / "state" / locksync.PENDING).exists()
    assert "queue replayed: 1" in err  # step 1: the sync replayed the queued relock before the delete
    assert DELTA not in err and "mr-delta" not in err
    assert DELTA.encode() not in cache.read_bytes()
    for p in backups.rglob("*"):
        if p.is_file():
            assert not any(t.encode() in p.read_bytes() for t in TERMS), p
    assert (tmp_path / "state" / "queue" / "relock.jsonl").read_text(encoding="utf-8") == ""
    _no_trace(tmp_path, url, paths)
    rows = admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0]
    for _ in range(2):
        code, out, err = _run(tmp_path, url, ["lock", "sync"], paths)
        assert code == 0, err
        assert "purge: none" in out
    _no_trace(tmp_path, url, paths)
    assert admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0] == rows  # no orphan rows came back


def test_the_pending_purge_file_is_written_0600_with_the_former_names(api, tmp_path, monkeypatch):
    url, _admin = api
    paths = _ready(tmp_path, url)
    seen = {}

    def boom(ctx, terms):
        pend = tmp_path / "state" / locksync.PENDING
        seen["terms"] = json.loads(pend.read_text(encoding="utf-8"))["terms"]
        seen["mode"] = stat.S_IMODE(pend.stat().st_mode)
        raise RuntimeError("crash after the API delete")

    body = {"new_name": DELTA, "aliases": {"mr-delta": "mr-delta-old"}, "secret_refs": "keep"}
    _http(url, "POST", f"/hosts/{DELTA}/rename", body)  # a former alias name
    monkeypatch.setattr(locksync, "complete_purge", boom)
    assert _run(tmp_path, url, ["delete", DELTA, "--force"], paths)[0] == 1
    assert seen["mode"] == 0o600
    assert set(seen["terms"]) == {DELTA, "mr-delta-old", "delta-server", "mr-delta"}


def test_a_crash_after_the_api_delete_is_finished_by_the_next_sync(api, tmp_path, monkeypatch):
    url, admin = api
    paths = _ready(tmp_path, url)
    real = locksync.complete_purge

    def crash(ctx, terms):
        raise RuntimeError("injected crash after step 3")

    monkeypatch.setattr(locksync, "complete_purge", crash)
    code, _out, err = _run(tmp_path, url, ["delete", DELTA, "--force"], paths)
    assert code == 1 and "unexpected error (RuntimeError)" in err  # the last-resort handler
    pending = tmp_path / "state" / locksync.PENDING
    assert pending.exists()
    assert _run(tmp_path, dead_url(), ["lock", "relock", DELTA], paths)[0] == 0  # queued after the delete
    assert admin.execute("SELECT count(*) FROM host WHERE name = %s", (DELTA,)).fetchone()[0] == 0
    assert DELTA.encode() in (Path(paths["lock_dir"]) / "registry.yaml").read_bytes()  # steps 4-7 not run
    monkeypatch.setattr(locksync, "complete_purge", real)
    code, out, err = _run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "purge: completed" in out
    assert "dropped 1 queued relock(s) of the deleted host" in err  # step 4 drops it, no name printed
    assert DELTA not in out + err
    assert not pending.exists()
    _no_trace(tmp_path, url, paths)


def _tree(root: Path) -> dict:
    return {
        str(p.relative_to(root)): hashlib.sha256(p.read_bytes()).hexdigest()
        for p in sorted(root.rglob("*"))
        if p.is_file()
    }


def test_the_pre_switch_copy_is_never_touched(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    pre = tmp_path / "pre-switch"
    (pre / "lock").mkdir(parents=True)
    (pre / "ssh_config").write_text(f"Host {DELTA} mr-delta\n", encoding="utf-8")
    (pre / "lock" / "registry.yaml").write_text(f'  - name: "{DELTA}"\n', encoding="utf-8")
    (pre / "manifest.json").write_text("{}\n", encoding="utf-8")
    before = _tree(pre)
    code, out, err = _run(tmp_path, url, ["delete", DELTA, "--force"], paths, pre_switch_dir=str(pre))
    assert code == 0, err
    assert "pre-switch copy retains mentions in 2 files (docs/decommission.md)" in err
    assert DELTA not in out + err
    for _ in range(2):
        assert _run(tmp_path, url, ["lock", "sync"], paths, pre_switch_dir=str(pre))[0] == 0
    assert _tree(pre) == before


def test_without_force_mentions_are_listed_with_exit_3_and_nothing_changes(api, tmp_path):
    url, admin = api
    paths = _ready(tmp_path, url)
    files = _local_files(tmp_path, paths)
    rows = admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0]
    code, out, err = _run(tmp_path, url, ["delete", DELTA], paths)
    assert code == 3, err
    assert "mentions" in err
    listed = [x for x in out.splitlines() if x.strip()]
    assert listed and all("\t" in x for x in listed)  # table<TAB>row<TAB>field<TAB>term
    assert not (tmp_path / "state" / locksync.PENDING).exists()
    assert _local_files(tmp_path, paths) == files
    assert admin.execute("SELECT count(*) FROM host WHERE name = %s", (DELTA,)).fetchone()[0] == 1
    assert admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0] == rows


def test_offline_is_exit_4_and_nothing_changes(tmp_path):
    paths = _setup(tmp_path)
    files = _local_files(tmp_path, paths)
    code, _out, err = _run(tmp_path, dead_url(), ["delete", DELTA, "--force"], paths)
    assert code == 4, err
    assert _local_files(tmp_path, paths) == files
    assert not (tmp_path / "state" / locksync.PENDING).exists()


def test_a_failed_sync_refuses_the_delete_with_exit_4(api, tmp_path):
    url, admin = api
    paths = _setup(tmp_path)  # no audit cursor + a line the database lacks -> the sync refuses -> exit 1
    _append(paths, {"ts": "2026-12-08T02:00:00Z", "action": "note", "host": DELTA, "by": "core"})
    code, _out, err = _run(tmp_path, url, ["delete", DELTA, "--force"], paths)
    assert code == 4 and "sync" in err
    assert admin.execute("SELECT count(*) FROM host WHERE name = %s", (DELTA,)).fetchone()[0] == 1
    assert not (tmp_path / "state" / locksync.PENDING).exists()


def test_an_unlocked_host_is_refused_with_exit_3(api, tmp_path):
    url, admin = api
    paths = _ready(tmp_path, url)
    code, _out, err = _run(tmp_path, url, ["delete", "mr-alpha-server", "--force"], paths)  # UNLOCKED fixture
    assert code == 3, err
    assert "relock-first" in err
    assert admin.execute("SELECT count(*) FROM host WHERE name = 'mr-alpha-server'").fetchone()[0] == 1
    assert not (tmp_path / "state" / locksync.PENDING).exists()


def test_an_unknown_host_is_exit_1(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    code, _out, err = _run(tmp_path, url, ["delete", "omega-box", "--force"], paths)
    assert code == 1 and "not found" in err
    assert not (tmp_path / "state" / locksync.PENDING).exists()
    assert os.listdir(tmp_path / "state")  # state stays (cursor, cache)


# ---------------------------------------------------------------- B14:h1 pending-purge facts


def test_b14_h1_a_former_name_another_host_carries_now_is_no_purge_term(api, tmp_path, monkeypatch):
    url, _admin = api
    paths = _ready(tmp_path, url)
    body = {"new_name": DELTA, "aliases": {"mr-delta": "mr-delta-old"}, "secret_refs": "keep"}
    _http(url, "POST", f"/hosts/{DELTA}/rename", body)
    _http(
        url, "POST", "/hosts", {"name": "mr-delta", "group": "lab", "aliases": []}
    )  # the former alias, reused
    seen = {}

    def capture(ctx, terms):
        seen["terms"] = list(terms)
        raise RuntimeError("stop after the API delete")

    monkeypatch.setattr(locksync, "complete_purge", capture)
    assert _run(tmp_path, url, ["delete", DELTA, "--force"], paths)[0] == 1
    assert "mr-delta" not in seen["terms"] and "mr-delta-old" in seen["terms"]
    pend = json.loads((tmp_path / "state" / locksync.PENDING).read_text(encoding="utf-8"))
    assert "mr-delta" not in pend["terms"]


def _pending(tmp: Path, terms: list[str], age: float) -> Path:
    pend = tmp / "state" / locksync.PENDING
    pend.parent.mkdir(exist_ok=True)
    pend.write_text(json.dumps({"terms": terms}), encoding="utf-8")
    pend.chmod(0o600)
    stamp = pend.stat().st_mtime - age
    os.utime(pend, (stamp, stamp))
    return pend


def test_b14_h1_a_stale_pending_purge_of_a_host_that_still_exists_purges_nothing(api, tmp_path):
    """Offline before the DELETE reached the API: the next sync must not purge a live host's traces."""
    url, _admin = api
    paths = _ready(tmp_path, url)
    before = _local_files(tmp_path, paths)
    pend = _pending(tmp_path, list(TERMS), age=3600)
    code, out, err = _run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "purge: dropped" in out
    assert not pend.exists()
    after = _local_files(tmp_path, paths)
    assert DELTA.encode() in after["registry.yaml"] and after["registry.yaml"] == before["registry.yaml"]


def test_b14_h1_a_fresh_pending_purge_of_an_existing_host_waits(api, tmp_path):
    url, _admin = api
    paths = _ready(tmp_path, url)
    pend = _pending(tmp_path, list(TERMS), age=0)
    code, out, _err = _run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1 and "purge: waiting" in out and pend.exists()


def test_b14_h1_a_delete_answered_504_after_commit_keeps_pending_and_sync_finishes(
    api, tmp_path, monkeypatch
):
    url, admin = api
    paths = _ready(tmp_path, url)
    from msm_inventory import client as api_client

    real = api_client.Client.request

    def gateway_timeout(self, method, path, body=None, query=None, headers=None):
        answer = real(self, method, path, body, query=query, headers=headers)
        if method == "DELETE":
            raise api_client.ApiError(504, "gateway-timeout")
        return answer

    monkeypatch.setattr(api_client.Client, "request", gateway_timeout)
    code, _out, err = _run(tmp_path, url, ["delete", DELTA, "--force"], paths)
    assert code != 0, err
    pending = tmp_path / "state" / locksync.PENDING
    assert pending.exists()
    assert admin.execute("SELECT count(*) FROM host WHERE name = %s", (DELTA,)).fetchone()[0] == 0
    monkeypatch.setattr(api_client.Client, "request", real)
    code, out, err = _run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "purge: completed" in out and not pending.exists()
    _no_trace(tmp_path, url, paths)
