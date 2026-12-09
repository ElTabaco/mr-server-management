"""T33A: lockops - unlock, relock, relock queue (plan 1.7 rules 2-5, D3, e1, e6).

    inventory lock status
    inventory lock unlock HOST --task T --authorization TEXT
    inventory lock relock HOST [--reason R]
    inventory lock relock --all

Every lock dir, registry, audit.log and state_dir is a tmp copy of the T58B fixtures (never a live path). The
race test spawns its flock holder only through run_tool (kind python).
"""

import io
import json
import shutil
import sys
import threading
import time
from pathlib import Path

import pytest
from cli_fixtures import RW, dead_url, running_api
from subproc import run_tool

from msm_inventory import cli, lockops
from msm_inventory.parsers import lock_registry

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
ALPHA, GAMMA = "mr-alpha-server", "mr-gamma-nas"


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _lock_dir(tmp: Path) -> Path:
    d = tmp / "lock"
    d.mkdir()
    for name in ("registry.yaml", "audit.log"):
        shutil.copy(FIX / name, d / name)
    return d


def run(tmp: Path, url: str, args: list[str]):
    cfg = tmp / "config.json"
    body = {"state_dir": str(tmp / "state"), "paths": {"lock_dir": str(tmp / "lock")}}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _local(tmp: Path, name: str) -> dict:
    reg = lock_registry.parse((tmp / "lock" / "registry.yaml").read_text(encoding="utf-8"))
    return next(h for h in reg.hosts if h["name"] == name)


def _db(admin, name: str) -> tuple:
    return admin.execute(
        "SELECT coalesce(l.state, 'LOCKED'), l.unlocked_for FROM host h"
        " LEFT JOIN host_lock l ON l.host_id = h.id WHERE h.name = %s",
        (name,),
    ).fetchone()


def _audit(tmp: Path) -> list[dict]:
    return [json.loads(x) for x in (tmp / "lock" / "audit.log").read_text(encoding="utf-8").splitlines()]


def _queue(tmp: Path) -> list[dict]:
    path = tmp / "state" / "queue" / "relock.jsonl"
    if not path.exists():
        return []
    return [json.loads(x) for x in path.read_text(encoding="utf-8").splitlines()]


def _bytes(tmp: Path) -> dict:
    files = [
        tmp / "lock" / "registry.yaml",
        tmp / "lock" / "audit.log",
        tmp / "state" / "queue" / "relock.jsonl",
    ]
    return {p.name: p.read_bytes() if p.exists() else None for p in files}


UNLOCK = ["lock", "unlock", GAMMA, "--task", "omega-task", "--authorization", "owner said yes for omega"]


# ---------------------------------------------------------------- unlock


def test_online_unlock_writes_db_local_and_the_api_audit_line(api, tmp_path):
    url, admin = api
    _lock_dir(tmp_path)
    before = len(_audit(tmp_path))
    code, out, err = run(tmp_path, url, UNLOCK)
    assert code == 0, err
    assert _db(admin, GAMMA) == ("UNLOCKED", "omega-task")
    local = _local(tmp_path, GAMMA)
    assert local["state"] == "UNLOCKED" and local["unlocked_for"] == "omega-task"
    assert local["unlocked_by_text"] == "owner said yes for omega" and local["unlocked_at"]
    lines = _audit(tmp_path)
    assert len(lines) == before + 1
    last = lines[-1]
    assert (last["action"], last["host"], last["task"]) == ("unlock", GAMMA, "omega-task")
    stored = admin.execute(
        "SELECT natural_key FROM lock_audit WHERE action = 'unlock' AND host_text = %s ORDER BY seq DESC",
        (GAMMA,),
    ).fetchone()[0]
    assert stored.startswith(lockops.natural_digest(last))
    assert local["unlocked_at"] == last["ts"]
    # everything else of the registry is byte-identical apart from the gamma block
    old = (FIX / "registry.yaml").read_text(encoding="utf-8").splitlines()
    new = (tmp_path / "lock" / "registry.yaml").read_text(encoding="utf-8").splitlines()
    assert len(old) == len(new) and sum(a != b for a, b in zip(old, new, strict=True)) == 4


def test_offline_unlock_is_exit_4_and_changes_nothing(tmp_path):
    _lock_dir(tmp_path)
    before = _bytes(tmp_path)
    code, _out, err = run(tmp_path, dead_url(), UNLOCK)
    assert code == 4 and "unlock impossible offline" in err
    assert _bytes(tmp_path) == before


def test_api_ok_but_local_write_failure_keeps_the_host_locked(api, tmp_path, monkeypatch):
    url, admin = api
    _lock_dir(tmp_path)

    def broken(*args, **kwargs):
        raise OSError("disk full")

    monkeypatch.setattr(lockops.atomic, "write", broken)
    code, _out, err = run(tmp_path, url, UNLOCK)
    assert code == 1 and "stays LOCKED" in err
    assert _local(tmp_path, GAMMA)["state"] == "LOCKED"
    assert _db(admin, GAMMA)[0] == "UNLOCKED"  # the next sync relocks the DB (T33B)


def test_unlock_of_a_host_missing_locally_keeps_it_locked(api, tmp_path):
    url, admin = api
    d = _lock_dir(tmp_path)
    text = (d / "registry.yaml").read_text(encoding="utf-8")
    start = text.index(f'  - name: "{GAMMA}"')
    end = text.index("  - name:", start + 1)
    (d / "registry.yaml").write_text(text[:start] + text[end:], encoding="utf-8")
    code, _out, err = run(tmp_path, url, UNLOCK)
    assert code == 1 and "stays LOCKED" in err
    assert GAMMA not in (d / "registry.yaml").read_text(encoding="utf-8")


def test_a_relock_while_unlock_waits_for_the_flock_wins(api, tmp_path):
    """A process (the core's role) holds <lock_dir>/.lock and relocks the host while unlock waits."""
    url, admin = api
    d = _lock_dir(tmp_path)
    assert _local(tmp_path, ALPHA)["state"] == "UNLOCKED"
    marker = tmp_path / "holding"
    child = f"""
import fcntl, json, os, sys, time
d = sys.argv[1]
fd = os.open(os.path.join(d, ".lock"), os.O_RDWR | os.O_CREAT, 0o600)
fcntl.flock(fd, fcntl.LOCK_EX)
open(sys.argv[2], "w").close()
time.sleep(1.5)
path = os.path.join(d, "registry.yaml")
text = open(path, encoding="utf-8").read()
block = text.index('  - name: "{ALPHA}"')
end = text.index("  - name:", block + 1)
part = text[block:end]
for key in ("unlocked_for", "unlocked_by_text", "unlocked_at"):
    line = next(x for x in part.split("\\n") if x.startswith("    " + key + ":"))
    part = part.replace(line, "    " + key + ": null")
part = part.replace('state: "UNLOCKED"', 'state: "LOCKED"')
open(path, "w", encoding="utf-8").write(text[:block] + part + text[end:])
line = {{"ts": "2026-12-08T00:00:00Z", "action": "relock", "host": "{ALPHA}", "by": "core",
        "previous_state": "UNLOCKED", "previous_task": "example-task"}}
with open(os.path.join(d, "audit.log"), "a", encoding="utf-8") as fh:
    fh.write(json.dumps(line, ensure_ascii=False) + "\\n")
fcntl.flock(fd, fcntl.LOCK_UN)
"""
    result = {}

    def unlock():
        while not marker.exists():
            time.sleep(0.02)
        args = ["lock", "unlock", ALPHA, "--task", "omega-race", "--authorization", "race authorization"]
        result["run"] = run(tmp_path, url, args)

    thread = threading.Thread(target=unlock)
    thread.start()
    res = run_tool("python", [sys.executable, "-c", child, str(d), str(marker)], {}, tmp_path, cwd=tmp_path)
    thread.join(60)
    assert res.returncode == 0, res.stderr
    code, _out, err = result["run"]
    assert code == 3 and "relock" in err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED"
    assert _db(admin, ALPHA) == ("UNLOCKED", "example-task")  # the API unlock never ran


# ---------------------------------------------------------------- relock + queue


def test_online_relock(api, tmp_path):
    url, admin = api
    _lock_dir(tmp_path)
    code, out, err = run(tmp_path, url, ["lock", "relock", ALPHA, "--reason", "omega done"])
    assert code == 0, err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED" and _db(admin, ALPHA)[0] == "LOCKED"
    last = _audit(tmp_path)[-1]
    assert (last["action"], last["host"], last["previous_task"]) == ("relock", ALPHA, "example-task")
    assert _queue(tmp_path) == []


def test_offline_relock_is_local_audited_and_queued(tmp_path):
    _lock_dir(tmp_path)
    code, out, err = run(tmp_path, dead_url(), ["lock", "relock", ALPHA])
    assert code == 0 and "QUEUED" in err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED"
    assert _audit(tmp_path)[-1]["action"] == "relock"
    queue = _queue(tmp_path)
    assert [(q["qseq"], q["host"]) for q in queue] == [(1, ALPHA)]
    code, out, err = run(
        tmp_path, dead_url(), ["lock", "relock", GAMMA]
    )  # already LOCKED locally: still queued
    assert code == 0
    assert [(q["qseq"], q["host"]) for q in _queue(tmp_path)] == [(1, ALPHA), (2, GAMMA)]
    assert _audit(tmp_path)[-1]["host"] == ALPHA  # no line for a host that did not change


def test_unlock_replays_a_non_empty_queue_first(api, tmp_path):
    url, admin = api
    _lock_dir(tmp_path)
    assert run(tmp_path, dead_url(), ["lock", "relock", ALPHA])[0] == 0
    assert _db(admin, ALPHA)[0] == "UNLOCKED"
    code, _out, err = run(tmp_path, url, UNLOCK)
    assert code == 0, err
    assert _db(admin, ALPHA)[0] == "LOCKED" and _queue(tmp_path) == []
    assert _db(admin, GAMMA)[0] == "UNLOCKED"


def test_queued_relock_of_a_host_the_api_does_not_know_is_dropped_without_its_name(api, tmp_path):
    url, _admin = api
    d = _lock_dir(tmp_path)
    text = (d / "registry.yaml").read_text(encoding="utf-8")
    (d / "registry.yaml").write_text(text.replace(GAMMA, "mr-omega-box"), encoding="utf-8")
    assert run(tmp_path, dead_url(), ["lock", "relock", "mr-omega-box"])[0] == 0
    code, out, err = run(tmp_path, url, UNLOCK[:2] + [ALPHA] + UNLOCK[3:])
    assert code == 0, err
    assert "dropped queued relock qseq=1 (host deleted)" in err and "mr-omega-box" not in out + err
    assert _queue(tmp_path) == []


def test_relock_all_offline_then_online(api, tmp_path):
    url, admin = api
    _lock_dir(tmp_path)
    code, _out, err = run(tmp_path, dead_url(), ["lock", "relock", "--all"])
    assert code == 0 and "QUEUED" in err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED"
    assert _audit(tmp_path)[-1] == {**_audit(tmp_path)[-1], "action": "relock", "all": True}
    assert len(_queue(tmp_path)) == 1 and _queue(tmp_path)[0]["all"] is True
    code, _out, err = run(tmp_path, url, ["lock", "relock", "--all"])
    assert code == 0, err
    assert _db(admin, ALPHA)[0] == "LOCKED" and _queue(tmp_path) == []


def test_relock_needs_a_host_or_all(tmp_path):
    _lock_dir(tmp_path)
    assert run(tmp_path, dead_url(), ["lock", "relock"])[0] == 2
    assert run(tmp_path, dead_url(), ["lock", "relock", ALPHA, "--all"])[0] == 2


def test_status_lists_local_and_db_states(api, tmp_path):
    url, _admin = api
    _lock_dir(tmp_path)
    code, out, err = run(tmp_path, url, ["lock", "status"])
    assert code == 0, err
    rows = {line.split()[0]: line.split()[1:3] for line in out.splitlines()[1:] if line.strip()}
    assert rows[ALPHA] == ["UNLOCKED", "UNLOCKED"] and rows[GAMMA] == ["LOCKED", "LOCKED"]
    code, out, err = run(tmp_path, dead_url(), ["lock", "status"])
    assert code == 0 and "offline" in err.lower()
    assert any(line.startswith(ALPHA) and "?" in line for line in out.splitlines())


def test_lock_commands_need_a_lock_dir(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(tmp_path / "state")}), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": dead_url(), "SERVER_MANAGEMENT_API_TOKEN": RW}
    code = cli.main(["lock", "relock", ALPHA], environ=env, out=io.StringIO(), err=io.StringIO())
    assert code == 2
