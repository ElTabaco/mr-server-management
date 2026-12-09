"""T60: unswitch = hermes/install.py --rollback on tmp copies (plan 3 Unswitch, c3-a1, c4-e1, c4-e2, c4-e5).

Sequence: pre-switch copy -> install -> allow_live_write true -> generate --live --adopt -> cron id
recorded -> migration switch -> wrapper unlock + relock -> --rollback -> everything as before the
switch, switched=false, `import --initial --replace` works again.
The API is the local test API, `hermes` a fake binary in tmp.
"""

import difflib
import hashlib
import io
import json
import os
import sys

import pytest
from cli_fixtures import RW, dead_url, running_api
from installer_fixtures import ALPHA, GAMMA, Layout, Poller
from subproc import run_tool

from msm_inventory import cli

AUTH = "owner: undo the omega switch"


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _env(url: str) -> dict:
    return {"SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}


def _cli(lay: Layout, url: str, args: list[str]):
    env = {"MSM_CONFIG": str(lay.config), **_env(url)}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _switched(admin) -> bool:
    return admin.execute("SELECT value FROM setting WHERE key = 'migration.switched'").fetchone()[0]


def _sha(p) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


def _switch(lay: Layout, url: str, admin) -> dict:
    """G14 on tmp copies; returns the pre-switch snapshot."""
    before = lay.snapshot()
    assert lay.pre_switch_copy().returncode == 0
    res = lay.install()
    assert res.returncode == 0, res.stderr
    lay.write_config(allow_live_write=True)
    code, _out, err = _cli(lay, url, ["generate", "all", "--live", "--adopt"])
    assert code == 0, err
    jobs = [{"id": "omega01", "command": "inventory lock sync"}]
    (lay.hermes.parent / "fake-hermes.jobs.json").write_text(json.dumps(jobs), encoding="utf-8")
    (lay.pre / "cron-id").write_text("omega01\n", encoding="utf-8")
    assert _cli(lay, url, ["migration", "switch"])[0] == 0
    assert _switched(admin) is True
    # the installed wrapper, run by an interpreter that has PyYAML (the regeneration after unlock / relock
    # rewrites servers.yaml; this container's /usr/bin/python3 has no PyYAML)
    env = {"SERVER_LOCK_DIR": str(lay.lock), **_env(url)}
    wrapper = [sys.executable, str(lay.server_lock)]
    res = run_tool(
        "server-lock", [*wrapper, "unlock", GAMMA, "--task", "omega", "--authorization", "ok"], env, lay.tmp
    )
    assert res.returncode == 0, res.stderr
    res = run_tool("server-lock", [*wrapper, "relock", GAMMA], env, lay.tmp)
    assert res.returncode == 0, res.stderr
    return before


def test_rollback_restores_everything_and_the_retry_path_works(api, tmp_path):
    url, admin = api
    lay = Layout(tmp_path)
    before = _switch(lay, url, admin)
    # owner prose edited after the switch (c4-e1) and runtime files in the state_dir (c4-e2)
    md = lay.live / "Server-Groups.md"
    md.write_text(
        md.read_text(encoding="utf-8") + "\nOwner note written after the switch.\n", encoding="utf-8"
    )
    edited = md.read_bytes()
    (lay.state / "pending-purge.json").write_text(json.dumps({"terms": ["mr-omega-box"]}), encoding="utf-8")
    (lay.state / "queue").mkdir(exist_ok=True)
    (lay.state / "queue" / "relock.jsonl").write_text(
        '{"qseq": 9, "host": "mr-omega-box"}\n', encoding="utf-8"
    )
    with Poller(lay.server_lock) as poll:
        res = lay.rollback(_env(url))
    assert res.returncode == 0, res.stdout + res.stderr
    assert poll.polls > 0 and poll.misses == 0
    assert lay.snapshot() == before  # tools byte-identical with their modes, 5 artifacts, no *-core / sibling
    assert lay.config_doc()["allow_live_write"] is False
    log = (lay.hermes.parent / "fake-hermes.log").read_text(encoding="utf-8").splitlines()
    assert "cron remove omega01" in log and log[-1] == "cron list"
    assert json.loads((lay.hermes.parent / "fake-hermes.jobs.json").read_text(encoding="utf-8")) == []
    assert _switched(admin) is False
    events = admin.execute(
        "SELECT detail FROM event WHERE kind = 'migration' AND action = 'unswitch'"
    ).fetchall()
    assert events == [({"authorization": AUTH},)]
    # c4-e1: the edited Server-Groups.md is saved before the restore, its prose diff reported
    saved = [d for d in os.listdir(lay.pre) if d.startswith("unswitch-")]
    assert len(saved) == 1
    assert (lay.pre / saved[0] / "server_groups").read_bytes() == edited
    report = next(x for x in res.stdout.splitlines() if x.startswith("server_groups: "))
    copy = (lay.pre / "server_groups").read_text(encoding="utf-8").splitlines()
    want = sum(1 for d in difflib.ndiff(copy, edited.decode().splitlines()) if d[:1] in "+-")
    assert want >= 2 and report.startswith(f"server_groups: {want} line(s) differ"), report
    # c4-e2: the runtime files are archived, not left for the next sync
    assert not (lay.state / "pending-purge.json").exists() and not (lay.state / "queue").exists()
    assert (lay.pre / saved[0] / "state" / "pending-purge.json").exists()
    # every host is LOCKED for the restored original
    assert {lay.check(h).returncode for h in lay.hosts()} == {3}
    # G12 retry: import --initial --replace works again
    files = [f"{k}={v}" for k, v in lay.paths().items()]
    code, _out, err = _cli(lay, url, ["import", "--initial", "--replace", "--from-files", *files])
    assert code == 0, err
    # a sync afterwards writes none of the 5 files (allow_live_write is false again)
    hashes = {str(p): _sha(p) for p in lay.artifacts()}
    _cli(lay, url, ["lock", "sync"])
    assert {str(p): _sha(p) for p in lay.artifacts()} == hashes
    # the second rollback is a no-op
    snap, cfg = lay.snapshot(), lay.config.read_bytes()
    res = lay.rollback(_env(url))
    assert res.returncode == 0, res.stdout + res.stderr
    assert lay.snapshot() == snap and lay.config.read_bytes() == cfg
    assert len([d for d in os.listdir(lay.pre) if d.startswith("unswitch-")]) == 1
    assert len(admin.execute("SELECT 1 FROM event WHERE action = 'unswitch'").fetchall()) == 1


def test_a_tampered_copy_is_exit_3_and_changes_nothing(api, tmp_path):
    url, admin = api
    lay = Layout(tmp_path)
    _switch(lay, url, admin)
    copy = lay.pre / "ssh_config"
    data = bytearray(copy.read_bytes())
    data[0] ^= 1
    copy.write_bytes(bytes(data))
    snap, cfg = lay.snapshot(), lay.config.read_bytes()
    res = lay.rollback(_env(url))
    assert res.returncode == 3 and "manifest" in res.stderr
    assert lay.snapshot() == snap and lay.config.read_bytes() == cfg
    assert _switched(admin) is True
    assert not (lay.hermes.parent / "fake-hermes.log").exists()


def test_rollback_offline_does_the_local_steps_and_exits_4(api, tmp_path):
    url, admin = api
    lay = Layout(tmp_path)
    before = _switch(lay, url, admin)
    res = lay.rollback(_env(dead_url()))
    assert res.returncode == 4 and "switched not reset" in res.stderr
    assert lay.snapshot() == before and lay.config_doc()["allow_live_write"] is False
    assert _switched(admin) is True
    res = lay.rollback(_env(url))  # rerun when online
    assert res.returncode == 0, res.stderr
    assert _switched(admin) is False


def test_rollback_without_authorization_while_switched_is_exit_4(api, tmp_path):
    url, admin = api
    lay = Layout(tmp_path)
    before = _switch(lay, url, admin)
    res = lay.rollback(_env(url), authorization=None)
    assert res.returncode == 4 and "--authorization" in res.stderr
    assert lay.snapshot() == before


def test_rollback_of_a_failed_g14_before_the_switch(api, tmp_path):
    """G14 failed after the install, before `migration switch`: no --authorization needed."""
    url, admin = api
    lay = Layout(tmp_path)
    before = lay.snapshot()
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    res = lay.rollback(_env(url), authorization=None)
    assert res.returncode == 0, res.stderr
    assert lay.snapshot() == before and _switched(admin) is False
    assert {lay.check(h).returncode for h in lay.hosts()} == {3}
    assert ALPHA in lay.hosts()


def test_rollback_reports_an_orphan_sync_job(api, tmp_path):
    """c4-e5: a sync job that is not the recorded id still makes the verification fail (exit 1)."""
    url, admin = api
    lay = Layout(tmp_path)
    _switch(lay, url, admin)
    jobs = [
        {"id": "omega01", "command": "inventory lock sync"},
        {"id": "omega02", "command": "inventory lock sync"},
    ]
    (lay.hermes.parent / "fake-hermes.jobs.json").write_text(json.dumps(jobs), encoding="utf-8")
    res = lay.rollback(_env(url))
    assert res.returncode == 1 and "inventory lock sync" in res.stderr
    assert _switched(admin) is False


# ---------------------------------------------------------------- B15 rework


def _blocks(lay: Layout, jobs: list[dict]) -> None:
    (lay.hermes.parent / "fake-hermes.format").write_text("blocks\n", encoding="utf-8")
    (lay.hermes.parent / "fake-hermes.jobs.json").write_text(json.dumps(jobs), encoding="utf-8")


SYNC_JOB = {"name": "msm-lock-sync", "script": "msm-lock-sync.sh"}


def test_b15_i4_rollback_finds_an_orphan_sync_job_in_the_real_list_format(api, tmp_path):
    """The real `hermes cron list` prints one block per job (id line + Name:/Script: lines, no command text):
    an orphan sync job is still found by its fixed name (G14 step 6 creates it as `msm-lock-sync`)."""
    url, admin = api
    lay = Layout(tmp_path)
    _switch(lay, url, admin)
    _blocks(lay, [{"id": "omega01", **SYNC_JOB}, {"id": "omega02", **SYNC_JOB}])
    res = lay.rollback(_env(url))
    assert res.returncode == 1 and "msm-lock-sync" in res.stderr, res.stdout + res.stderr
    log = (lay.hermes.parent / "fake-hermes.log").read_text(encoding="utf-8").splitlines()
    assert "cron remove omega01" in log and "cron remove omega02" not in log


def test_b15_i4_rollback_with_the_real_list_format_and_only_the_recorded_job(api, tmp_path):
    url, admin = api
    lay = Layout(tmp_path)
    before = _switch(lay, url, admin)
    _blocks(lay, [{"id": "omega01", **SYNC_JOB}, {"id": "omega03", "name": "eta-backup-box"}])
    res = lay.rollback(_env(url))
    assert res.returncode == 0, res.stdout + res.stderr
    assert lay.snapshot() == before
    jobs = json.loads((lay.hermes.parent / "fake-hermes.jobs.json").read_text(encoding="utf-8"))
    assert [j["id"] for j in jobs] == ["omega03"]


def test_b15_i5_the_installed_tools_run_by_their_own_interpreters(api, tmp_path):
    """B14-D1 proven end to end: the wrapper run through its shebang (/usr/bin/python3, no PyYAML here)
    re-execs under the installed venv for unlock + relock (both regenerate servers.yaml), and the installed
    launcher (pinned to the venv python) generates llm_registry - no test interpreter involved."""
    url, admin = api
    lay = Layout(tmp_path)
    assert lay.pre_switch_copy().returncode == 0
    assert lay.install().returncode == 0
    venv_python = str(lay.prefix / "venv" / "bin" / "python")
    assert lay.server_lock.read_text(encoding="utf-8").startswith("#!/usr/bin/python3\n")
    launcher = (lay.prefix / "bin" / "inventory").read_text(encoding="utf-8")
    assert f"exec {venv_python} -c " in launcher  # the launcher's interpreter is pinned to the venv
    lay.write_config(allow_live_write=True)
    assert _cli(lay, url, ["generate", "all", "--live", "--adopt"])[0] == 0
    env = {"SERVER_LOCK_DIR": str(lay.lock), **_env(url)}
    res = run_tool(
        "server-lock",
        [str(lay.server_lock), "unlock", GAMMA, "--task", "omega", "--authorization", "ok"],
        env,
        lay.tmp,
    )
    assert res.returncode == 0 and "Traceback" not in res.stderr, res.stderr
    assert lay.check(GAMMA).returncode == 0
    res = run_tool("server-lock", [str(lay.server_lock), "relock", GAMMA], env, lay.tmp)
    assert res.returncode == 0 and "Traceback" not in res.stderr, res.stderr
    assert lay.check(GAMMA).returncode == 3
    out = lay.tmp / "gen-out"
    out.mkdir()
    res = run_tool(
        "stub",
        [str(lay.prefix / "bin" / "inventory"), "generate", "llm-registry", "--out-dir", str(out)],
        {**_env(url), "MSM_CONFIG": str(lay.config)},
        lay.tmp,
    )
    assert res.returncode == 0, res.stderr
    assert (out / "servers.yaml").stat().st_size > 0
