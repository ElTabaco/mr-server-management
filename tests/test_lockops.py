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
    assert _db(admin, GAMMA)[0] == "LOCKED"  # B13:l4: relocked in the database at once (best effort)


def test_unlock_of_a_host_missing_locally_keeps_it_locked(api, tmp_path):
    url, admin = api
    d = _lock_dir(tmp_path)
    text = (d / "registry.yaml").read_text(encoding="utf-8")
    start = text.index(f'  - name: "{GAMMA}"')
    end = text.index("  - name:", start + 1)
    (d / "registry.yaml").write_text(text[:start] + text[end:], encoding="utf-8")
    code, _out, err = run(tmp_path, url, UNLOCK)
    assert code == 1 and "not in the local registry" in err
    assert GAMMA not in (d / "registry.yaml").read_text(encoding="utf-8")
    assert _db(admin, GAMMA)[0] == "LOCKED"  # B13:l4: nothing was sent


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


def test_b14_k1_relock_host_with_all_relocks_every_host_like_the_core(tmp_path):
    d = _lock_dir(tmp_path)
    text = (d / "registry.yaml").read_text(encoding="utf-8")
    (d / "registry.yaml").write_text(_unlock_text(text, GAMMA), encoding="utf-8")
    code, _out, err = run(tmp_path, dead_url(), ["lock", "relock", ALPHA, "--all"])
    assert code == 0 and "QUEUED" in err, err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED" and _local(tmp_path, GAMMA)["state"] == "LOCKED"
    assert _queue(tmp_path)[0]["all"] is True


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


# ---------------------------------------------------------------- B13 rework


def _stub_client(monkeypatch, answers: dict):
    """Client.request replaced: path suffix -> answer (callable or value); every call is recorded."""
    calls = []

    def request(self, method, path, body=None, query=None, headers=None):
        calls.append((method, path, body))
        for suffix, answer in answers.items():
            if path.endswith(suffix):
                return answer(body) if callable(answer) else answer
        return {}

    monkeypatch.setattr(lockops.api_client.Client, "request", request)
    return calls


def _good_answer(body, **over):
    line = {
        "ts": "2026-12-09T00:00:00Z",
        "action": "unlock",
        "host": GAMMA,
        "by": "hermes",
        "task": body["task"],
        "authorization": body["authorization"],
        "previous_state": "LOCKED",
    }
    line.update(over.pop("line", {}))
    return {"host": GAMMA, "state": "UNLOCKED", "changed": True, "line": line, **over}


BAD_ANSWERS = {
    "empty-body": None,
    "null-object": {},
    "changed-false": {"changed": False},
    "state-locked": lambda b: _good_answer(b, state="LOCKED"),
    "no-line": lambda b: {**_good_answer(b), "line": None},
    "other-host": lambda b: _good_answer(b, line={"host": "mr-omega-box"}),
    "answer-host-other": lambda b: _good_answer(b, host="mr-omega-box"),
    "wrong-action": lambda b: _good_answer(b, line={"action": "relock"}),
    "wrong-task": lambda b: _good_answer(b, line={"task": "another task"}),
    "blank-task": lambda b: _good_answer(b, line={"task": " "}),
    "wrong-authorization": lambda b: _good_answer(b, line={"authorization": "someone else"}),
    "no-ts": lambda b: _good_answer(b, line={"ts": ""}),
    "list": [],
}


@pytest.mark.parametrize("kind", sorted(BAD_ANSWERS))
def test_b13_l1_unlock_writes_nothing_unless_the_answer_proves_the_unlock(tmp_path, monkeypatch, kind):
    _lock_dir(tmp_path)
    before = _bytes(tmp_path)
    calls = _stub_client(monkeypatch, {"/lock/unlock": BAD_ANSWERS[kind]})
    code, out, err = run(tmp_path, "http://127.0.0.1:9", UNLOCK)
    assert code == 3, (kind, err)
    assert "answer was not understood" in err and "stays LOCKED" in err
    assert _bytes(tmp_path) == before  # registry, audit.log and queue byte-unchanged (no audit line)
    assert _local(tmp_path, GAMMA)["state"] == "LOCKED"
    assert any(p.endswith("/lock/relock") for _m, p, _b in calls)  # best effort: relock the DB at once


def test_b13_l1_a_proving_answer_unlocks(tmp_path, monkeypatch):
    _lock_dir(tmp_path)
    _stub_client(monkeypatch, {"/lock/unlock": _good_answer, "/llm-registry": {}})
    monkeypatch.setattr(lockops.regen, "after_write", lambda ctx: 0)
    code, _out, err = run(tmp_path, "http://127.0.0.1:9", UNLOCK)
    assert code == 0, err
    assert _local(tmp_path, GAMMA)["unlocked_for"] == "omega-task"


def _relock_during_replay(monkeypatch, tmp_path, url, args):
    """A relock (a second terminal) runs after unlock started and before it takes the flock."""
    real, done = lockops.replay_queue, []

    def replay(ctx, paths=None):
        notices = real(ctx, paths)
        if not done:
            done.append(None)
            done[0] = run(tmp_path, url, ["lock", "relock", *args])
        return notices

    monkeypatch.setattr(lockops, "replay_queue", replay)
    return done


@pytest.mark.parametrize("args", [[GAMMA], ["--all"]], ids=["host", "all"])
def test_b13_l2_a_relock_of_a_still_locked_host_during_a_pending_unlock_wins(
    api, tmp_path, monkeypatch, args
):
    url, admin = api
    _lock_dir(tmp_path)
    assert _local(tmp_path, GAMMA)["state"] == "LOCKED"
    done = _relock_during_replay(monkeypatch, tmp_path, url, args)
    code, _out, err = run(tmp_path, url, UNLOCK)
    assert done and done[0][0] == 0, done
    assert code == 3 and "relock" in err
    assert _local(tmp_path, GAMMA)["state"] == "LOCKED"
    assert _db(admin, GAMMA)[0] == "LOCKED"  # the API unlock never ran


def test_b13_l2_an_offline_relock_during_a_pending_unlock_wins(api, tmp_path, monkeypatch):
    url, admin = api
    _lock_dir(tmp_path)
    _relock_during_replay(monkeypatch, tmp_path, dead_url(), [GAMMA])
    code, _out, err = run(tmp_path, url, UNLOCK)
    assert code == 3 and "relock" in err
    assert _db(admin, GAMMA)[0] == "LOCKED"


def test_b13_l3_an_invalid_reason_is_dropped_and_the_relock_still_runs(api, tmp_path):
    url, admin = api
    _lock_dir(tmp_path)
    code, _out, err = run(tmp_path, dead_url(), ["lock", "relock", ALPHA, "--reason", "line one\nline two"])
    assert code == 0 and "reason dropped" in err and "line one" not in err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED"
    assert "reason" not in _audit(tmp_path)[-1] and "reason" not in _queue(tmp_path)[0]
    code, _out, err = run(tmp_path, url, UNLOCK)  # the next unlock is not wedged
    assert code == 0, err
    assert _db(admin, ALPHA)[0] == "LOCKED" and _queue(tmp_path) == []


def test_b13_l3_a_poisoned_queue_entry_is_quarantined_and_never_blocks_unlock(api, tmp_path):
    url, admin = api
    _lock_dir(tmp_path)
    qdir = tmp_path / "state" / "queue"
    qdir.mkdir(parents=True)
    bad = {"qseq": 1, "host": ALPHA, "by": "hermes", "reason": "tab\there", "ts": "2026-12-09T00:00:00Z"}
    (qdir / "relock.jsonl").write_text(json.dumps(bad) + "\n", encoding="utf-8")
    code, out, err = run(tmp_path, url, UNLOCK)
    assert code == 0, err
    assert "quarantined queued relock qseq=1 (API 422)" in err and ALPHA not in err
    assert _queue(tmp_path) == []
    refused = [json.loads(x) for x in (qdir / "refused.jsonl").read_text(encoding="utf-8").splitlines()]
    assert [r["qseq"] for r in refused] == [1]
    assert _db(admin, GAMMA)[0] == "UNLOCKED"


@pytest.mark.parametrize(
    ("flag", "value"),
    [("--task", "merge PR #12"), ("--authorization", "ok see #3 and #4"), ("--task", "a\tb")],
)
def test_b13_l4_texts_are_checked_before_the_api_call(api, tmp_path, flag, value):
    url, admin = api
    _lock_dir(tmp_path)
    before = _bytes(tmp_path)
    args = list(UNLOCK)
    args[args.index(flag) + 1] = value
    code, _out, err = run(tmp_path, url, args)
    assert code == 2, err
    assert value not in err
    assert _db(admin, GAMMA)[0] == "LOCKED" and _bytes(tmp_path) == before


def test_b13_r2_relock_writes_without_a_backup_when_the_backup_fails(tmp_path, monkeypatch):
    _lock_dir(tmp_path)
    real = lockops.atomic.write

    def no_backup(path, text, **kw):
        if kw.get("artifact") == "lock_registry" and kw.get("backup", True):
            raise lockops.atomic.AtomicWriteError("backup impossible")
        return real(path, text, **kw)

    monkeypatch.setattr(lockops.atomic, "write", no_backup)
    code, _out, err = run(tmp_path, dead_url(), ["lock", "relock", ALPHA])
    assert code == 0 and "without a backup" in err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED"


def test_b13_r2_a_failed_local_relock_still_relocks_the_database(api, tmp_path):
    url, admin = api
    d = _lock_dir(tmp_path)
    (d / "registry.yaml").write_text("not: [a registry\n", encoding="utf-8")
    code, _out, err = run(tmp_path, url, ["lock", "relock", ALPHA])
    assert code == 1 and "database" in err
    assert _db(admin, ALPHA)[0] == "LOCKED"


# ---------------------------------------------------------------- B14 rework (k1, k2, r2, B14-D2)


def _unlock_text(text: str, name: str) -> str:
    """TEXT with host NAME's four lock lines set to an UNLOCKED state (synthetic values)."""
    lines, out, mine = text.split("\n"), [], False
    values = {
        "state": "UNLOCKED",
        "unlocked_for": "omega-task",
        "unlocked_by_text": "omega",
        "unlocked_at": "x",
    }
    for line in lines:
        if line.startswith("  - name: "):
            mine = json.loads(line[len("  - name: ") :]) == name
        key = line[4:].split(":", 1)[0]
        if mine and line.startswith("    ") and key in values:
            line = f"    {key}: {json.dumps(values[key])}"
        out.append(line)
    return "\n".join(out)


# the live core resolves HOST with: strip, lower-case, a leading user@ dropped, name / alias / ip (B14-D2 adds
# host:port); ALPHA = mr-alpha-server, alias mr-alpha, ip 192.0.2.10, UNLOCKED in the fixture
TOKENS = [
    "192.0.2.10",
    "MR-ALPHA-SERVER",
    "ops@mr-alpha-server",
    "mr-alpha-server:22",
    "MR-Alpha",
    " mr-alpha ",
]


def _raise(exc):
    def answer(_body):
        raise exc

    return answer


@pytest.mark.parametrize("token", TOKENS)
def test_b14_k1_an_offline_relock_resolves_the_token_like_the_core(tmp_path, token):
    _lock_dir(tmp_path)
    code, _out, err = run(tmp_path, dead_url(), ["lock", "relock", token])
    assert code == 0 and "QUEUED" in err, err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED"
    assert _audit(tmp_path)[-1]["host"] == ALPHA
    assert [q["host"] for q in _queue(tmp_path)] == [ALPHA]


@pytest.mark.parametrize("token", TOKENS)
def test_b14_k1_a_relock_answered_by_an_api_error_resolves_the_token(tmp_path, monkeypatch, token):
    _lock_dir(tmp_path)
    calls = _stub_client(monkeypatch, {"/lock/relock": _raise(lockops.api_client.ApiError(500, "boom"))})
    code, _out, err = run(tmp_path, "http://127.0.0.1:9", ["lock", "relock", token])
    assert code == 0 and "QUEUED" in err, err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED"
    assert calls[0][1] == f"/hosts/{ALPHA}/lock/relock"  # the canonical name, never the raw token


@pytest.mark.parametrize("token", ["192.0.2.10", "OPS@MR-ALPHA-SERVER"])
def test_b14_k1_an_online_relock_by_ip_or_user_at_host_relocks_local_and_db(api, tmp_path, token):
    url, admin = api
    _lock_dir(tmp_path)
    code, _out, err = run(tmp_path, url, ["lock", "relock", token])
    assert code == 0, err
    assert _local(tmp_path, ALPHA)["state"] == "LOCKED" and _db(admin, ALPHA)[0] == "LOCKED"
    assert _queue(tmp_path) == []


def test_b14_k1_an_unknown_token_offline_does_not_claim_a_relock(tmp_path):
    d = _lock_dir(tmp_path)
    before = (d / "registry.yaml").read_bytes()
    code, _out, err = run(tmp_path, dead_url(), ["lock", "relock", "omega-box"])
    assert code == 0, err
    assert "relocked" not in err and "unknown" in err
    assert (d / "registry.yaml").read_bytes() == before


def test_b14_k3_an_unknown_token_online_is_exit_0_like_the_core(api, tmp_path):
    url, _admin = api
    _lock_dir(tmp_path)
    code, _out, err = run(tmp_path, url, ["lock", "relock", "omega-box"])
    assert code == 0 and "unknown hosts are always LOCKED" in err, err
    assert _queue(tmp_path) == []


def test_b14_d2_unlock_resolves_the_token_like_the_core(api, tmp_path):
    url, admin = api
    _lock_dir(tmp_path)
    args = list(UNLOCK)
    args[2] = "Ops@192.0.2.30"  # GAMMA's ip
    code, _out, err = run(tmp_path, url, args)
    assert code == 0, err
    assert _local(tmp_path, GAMMA)["state"] == "UNLOCKED" and _db(admin, GAMMA)[0] == "UNLOCKED"


def test_b14_r2_relock_all_is_per_host(tmp_path):
    """One entry the text edit cannot relock (no unlocked_at line) must not keep the others UNLOCKED."""
    d = _lock_dir(tmp_path)
    text = _unlock_text((d / "registry.yaml").read_text(encoding="utf-8"), GAMMA)
    lines = text.split("\n")
    start = lines.index(f"  - name: {json.dumps(ALPHA)}")
    drop = next(i for i in range(start, len(lines)) if lines[i].startswith("    unlocked_at: "))
    (d / "registry.yaml").write_text("\n".join(lines[:drop] + lines[drop + 1 :]), encoding="utf-8")
    code, _out, err = run(tmp_path, dead_url(), ["lock", "relock", "--all"])
    assert code == 1, err  # honest: one host could not be relocked locally
    assert ALPHA in err
    assert _local(tmp_path, GAMMA)["state"] == "LOCKED"
    assert _queue(tmp_path)[0]["all"] is True  # the database follows for every host
