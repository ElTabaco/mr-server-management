"""T33B: sync - queue replay, audit cursor, pending purge, reconcile, full regeneration
(plan 1.7 r6, r9, r10).

    inventory lock sync
    inventory lock audit-reconcile [--apply]

Every lock dir, artifact, state_dir and cursor is a tmp copy (never a live path).
"""

import io
import json
import os
import shutil
import stat
from pathlib import Path

import pytest
from cli_fixtures import RW, dead_url, running_api
from test_api_core import bearer

from msm_inventory import cli, lockops, locksync
from msm_inventory.parsers import lock_registry

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
ALPHA, GAMMA = "mr-alpha-server", "mr-gamma-nas"
PLACEHOLDER = locksync.PLACEHOLDER
ARTS = ("ssh_config", "ssh_sudo", "lock_registry", "llm_registry", "server_groups")


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _setup(tmp: Path) -> dict:
    live = tmp / "live"
    (live / "lock").mkdir(parents=True)
    for name in ("ssh_config", "ssh-sudo", "servers.yaml", "Server-Groups.md"):
        shutil.copy(FIX / name, live / name)
    for name in ("registry.yaml", "audit.log"):
        shutil.copy(FIX / name, live / "lock" / name)
    return {
        "ssh_config": str(live / "ssh_config"),
        "ssh_sudo": str(live / "ssh-sudo"),
        "lock_dir": str(live / "lock"),
        "llm_registry": str(live / "servers.yaml"),
        "server_groups": str(live / "Server-Groups.md"),
    }


def run(tmp: Path, url: str, args: list[str], paths: dict, live: bool = False):
    cfg = tmp / "config.json"
    body = {"state_dir": str(tmp / "state"), "paths": paths, "allow_live_write": live}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _audit_path(paths) -> Path:
    return Path(paths["lock_dir"]) / "audit.log"


def _append(paths, line: dict) -> None:
    with _audit_path(paths).open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(line, ensure_ascii=False) + "\n")


def _db_state(admin, name):
    return admin.execute(
        "SELECT coalesce(l.state, 'LOCKED') FROM host h LEFT JOIN host_lock l ON l.host_id = h.id"
        " WHERE h.name = %s",
        (name,),
    ).fetchone()[0]


def _audit_rows(admin) -> int:
    return admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0]


def _cursor(tmp) -> dict:
    return json.loads((tmp / "state" / "audit-cursor.json").read_text(encoding="utf-8"))


def _http(url: str, method: str, path: str, body=None):
    import urllib.request

    data = None if body is None else json.dumps(body).encode()
    req = urllib.request.Request(url + "/v1" + path, data=data, method=method, headers=bearer(RW))
    req.add_header("Content-Type", "application/json")
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - local test API
        return json.loads(resp.read() or b"null")


def _reconcile(tmp, url, paths):
    code, out, err = run(tmp, url, ["lock", "audit-reconcile", "--apply"], paths)
    assert code == 0, err
    return out


# ---------------------------------------------------------------- full sync


def test_sync_replays_pushes_relocks_regenerates_and_the_second_sync_is_a_noop(api, tmp_path):
    url, admin = api
    paths = _setup(tmp_path)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths, live=True)[0] == 0
    _reconcile(tmp_path, url, paths)
    rows = _audit_rows(admin)
    assert run(tmp_path, dead_url(), ["lock", "relock", ALPHA], paths)[0] == 0  # local + queued
    _http(
        url, "POST", f"/hosts/{GAMMA}/lock/unlock", {"task": "omega", "authorization": "db only", "by": "x"}
    )
    assert _db_state(admin, ALPHA) == "UNLOCKED" and _db_state(admin, GAMMA) == "UNLOCKED"
    # the local relock line equals the line the replayed API relock journals in the same second (same natural
    # key -> known); a line only the local file has is stored
    _append(paths, {"ts": "2026-12-08T04:00:00Z", "action": "note", "host": ALPHA, "by": "core"})
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths, live=True)
    assert code == 0, err
    assert _db_state(admin, ALPHA) == "LOCKED" and _db_state(admin, GAMMA) == "LOCKED"
    assert "queue replayed: 1" in out and "pushed: 1" in out and "relocked in the database: 1" in out
    assert not (tmp_path / "state" / "queue" / "relock.jsonl").read_text(encoding="utf-8")
    pushed = admin.execute(
        "SELECT action, host_text FROM lock_audit WHERE source = 'local' ORDER BY seq"
    ).fetchall()
    assert pushed == [("note", ALPHA)]
    assert _audit_rows(admin) == rows + 1 + 1 + 1 + 1  # replay relock, pushed line, db-only unlock + relock
    assert _cursor(tmp_path)["offset"] == _audit_path(paths).stat().st_size
    for name in ARTS:
        assert f"{name}: " in err, name
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths, live=True)
    assert code == 0, err
    assert "queue replayed: 0" in out and "pushed: 0" in out and "relocked in the database: 0" in out
    for name in ARTS:
        assert f"{name}: unchanged" in err, name


def test_a_replay_in_a_later_second_journals_the_local_relock_line_once(api, tmp_path):
    """B16 flake root cause: the replayed relock must reuse the queued line's ts, so its journal line has the
    natural key of the local line even when the replay runs in a later second (idempotent replay)."""
    import time

    url, admin = api
    paths = _setup(tmp_path)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths, live=True)[0] == 0
    _reconcile(tmp_path, url, paths)
    assert run(tmp_path, dead_url(), ["lock", "relock", ALPHA], paths)[0] == 0  # local + queued
    queued = json.loads((tmp_path / "state" / "queue" / "relock.jsonl").read_text(encoding="utf-8"))
    local = json.loads(_audit_path(paths).read_text(encoding="utf-8").splitlines()[-1])
    assert queued["ts"] == local["ts"]  # the queue entry carries the ts of the local line
    time.sleep(1.1)  # the replay runs in a later second
    rows = _audit_rows(admin)
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths, live=True)
    assert code == 0, err
    assert "queue replayed: 1" in out and "pushed: 0" in out, out
    assert _audit_rows(admin) == rows + 1  # the replayed relock only; the local line is known
    assert (
        admin.execute(
            "SELECT ts_text FROM lock_audit WHERE action = 'relock' AND host_text = %s"
            " ORDER BY seq DESC LIMIT 1",
            (ALPHA,),
        ).fetchone()[0]
        == local["ts"]
    )


def test_the_relock_route_takes_a_queued_ts_only_between_the_unlock_and_now(api):
    url, admin = api
    _http(
        url, "POST", f"/hosts/{GAMMA}/lock/unlock", {"task": "omega", "authorization": "db only", "by": "x"}
    )
    with pytest.raises(Exception, match="422"):  # not a UTC second
        _http(url, "POST", f"/hosts/{GAMMA}/lock/relock", {"by": "x", "ts": "2026-13-01T00:00:00Z"})
    answer = _http(url, "POST", f"/hosts/{GAMMA}/lock/relock", {"by": "x", "ts": "2001-01-01T00:00:00Z"})
    assert answer["line"]["ts"] > "2001-01-01T00:00:00Z"  # older than the unlock -> the route's now


def test_b18_l1_a_queued_relock_from_a_clock_ahead_is_journaled_with_the_routes_now(api):
    """B18:l1 (1): a local clock more than the skew ahead must not 422 the replay (it would be quarantined and
    the DB relocked only by reconciliation) - the line gets the route's now, as for a ts before the unlock."""
    url, _admin = api
    _http(
        url, "POST", f"/hosts/{GAMMA}/lock/unlock", {"task": "omega", "authorization": "db only", "by": "x"}
    )
    answer = _http(url, "POST", f"/hosts/{GAMMA}/lock/relock", {"by": "x", "ts": "2999-01-01T00:00:00Z"})
    assert answer["state"] == "LOCKED" and answer["line"]["ts"] < "2999-01-01T00:00:00Z"


def test_b18_l1_an_unreadable_unlock_time_gives_the_routes_now(api):
    """B18:l1 (2): when the stored unlock time is not a UTC second, the given ts cannot be bounded -> now."""
    url, admin = api
    _http(
        url, "POST", f"/hosts/{GAMMA}/lock/unlock", {"task": "omega", "authorization": "db only", "by": "x"}
    )
    admin.execute("SET session_replication_role = replica")  # the lock guard trigger refuses any direct edit
    admin.execute(
        "UPDATE host_lock SET unlocked_at_text = 'yesterday evening'"
        " WHERE host_id = (SELECT id FROM host WHERE name = %s)",
        (GAMMA,),
    )
    admin.execute("SET session_replication_role = DEFAULT")
    answer = _http(url, "POST", f"/hosts/{GAMMA}/lock/relock", {"by": "x", "ts": "2001-01-01T00:00:00Z"})
    assert answer["line"]["ts"] > "2001-01-01T00:00:00Z"


# ---------------------------------------------------------------- audit cursor


def _rewrite_prefix(paths):
    p = _audit_path(paths)
    p.write_text(p.read_text(encoding="utf-8").replace("example-task", "example-tusk", 1), encoding="utf-8")


def _shorter(paths):
    p = _audit_path(paths)
    lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
    p.write_text("".join(lines[:3]), encoding="utf-8")


def _new_inode(paths):
    p = _audit_path(paths)
    copy = p.with_name("audit.copy")
    shutil.copy(p, copy)
    os.replace(copy, p)


@pytest.mark.parametrize(
    "change", [_rewrite_prefix, _shorter, _new_inode], ids=["prefix", "shorter", "inode"]
)
def test_a_cursor_mismatch_pushes_nothing(api, tmp_path, change):
    url, admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    before = _cursor(tmp_path)
    change(paths)
    _append(paths, {"ts": "2026-12-08T01:00:00Z", "action": "relock", "host": ALPHA, "by": "omega"})
    rows = _audit_rows(admin)
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1 and "audit-cursor-mismatch" in err
    assert _audit_rows(admin) == rows and _cursor(tmp_path) == before


def test_without_a_cursor_and_a_line_the_database_lacks_sync_refuses_and_pushes_nothing(api, tmp_path):
    url, admin = api
    paths = _setup(tmp_path)
    assert run(tmp_path, url, ["migration", "switch"], paths)[0] == 0
    _append(paths, {"ts": "2026-12-08T02:00:00Z", "action": "relock", "host": ALPHA, "by": "omega"})
    rows = _audit_rows(admin)
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1
    assert "no audit cursor and 1 audit.log line(s) the database lacks" in err
    assert "`inventory lock audit-reconcile` (report), then `inventory lock audit-reconcile --apply`" in err
    assert ALPHA not in err and "pushed: 0" in out
    assert _audit_rows(admin) == rows and not (tmp_path / "state" / "audit-cursor.json").exists()


def test_without_a_cursor_the_first_sync_sets_it_when_the_database_holds_every_line(api, tmp_path):
    """G14 follow-up: right after the switch the database holds every audit.log line (G12 import) and no
    cursor exists; the first sync sets the cursor to EOF (what `audit-reconcile --apply` would do: 0 lines to
    push) instead of failing until someone runs audit-reconcile by hand."""
    url, admin = api
    paths = _setup(tmp_path)
    assert run(tmp_path, url, ["migration", "switch"], paths)[0] == 0
    rows = _audit_rows(admin)
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "pushed: 0" in out
    assert "audit cursor set to the end of audit.log (the database holds every line)" in err
    cur = _cursor(tmp_path)
    st = _audit_path(paths).stat()
    assert (cur["offset"], cur["ino"], cur["dev"]) == (st.st_size, st.st_ino, st.st_dev)
    assert _audit_rows(admin) == rows
    assert stat.S_IMODE((tmp_path / "state" / "audit-cursor.json").stat().st_mode) == 0o600
    _append(paths, {"ts": "2026-12-08T02:00:00Z", "action": "note", "host": ALPHA, "by": "core"})
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "pushed: 1" in out and "audit cursor set" not in err
    assert _audit_rows(admin) == rows + 1


def test_before_the_switch_a_sync_without_a_cursor_never_sets_one(api, tmp_path):
    """The cursor is runtime state of a switched install (an unswitch archives it, c4-e2): while
    migration.switched is false the sync only reports the missing cursor, so a second unswitch stays a
    no-op."""
    url, admin = api
    paths = _setup(tmp_path)
    rows = _audit_rows(admin)
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1
    assert "no audit cursor (migration not switched)" in err and "audit-reconcile --apply" in err
    assert "pushed: 0" in out and "audit cursor set" not in err
    assert _audit_rows(admin) == rows and not (tmp_path / "state" / "audit-cursor.json").exists()


def test_reconcile_pushes_only_lines_of_db_hosts_and_sets_the_cursor_to_eof(api, tmp_path):
    url, admin = api
    paths = _setup(tmp_path)
    _append(paths, {"ts": "2026-12-08T02:00:00Z", "action": "relock", "host": "mr-alpha", "by": "omega"})
    _append(paths, {"ts": "2026-12-08T02:01:00Z", "action": "relock", "host": "mr-omega-box", "by": "omega"})
    rows = _audit_rows(admin)
    code, out, err = run(tmp_path, url, ["lock", "audit-reconcile"], paths)  # report only
    assert code == 0, err
    assert "missing: 2" in out and "would push: 1" in out and "skipped: 1" in out
    assert _audit_rows(admin) == rows and not (tmp_path / "state" / "audit-cursor.json").exists()
    out = _reconcile(tmp_path, url, paths)
    assert "pushed: 1" in out and "skipped: 1" in out
    assert _audit_rows(admin) == rows + 1
    assert (
        admin.execute("SELECT count(*) FROM lock_audit WHERE host_text = 'mr-omega-box'").fetchone()[0] == 0
    )
    cur = _cursor(tmp_path)
    st = _audit_path(paths).stat()
    assert (cur["offset"], cur["ino"], cur["dev"]) == (st.st_size, st.st_ino, st.st_dev)


# ---------------------------------------------------------------- queue, fail-safe


def test_a_queued_relock_the_api_404s_is_dropped_with_a_name_free_notice(api, tmp_path):
    url, _admin = api
    paths = _setup(tmp_path)
    reg = Path(paths["lock_dir"]) / "registry.yaml"
    reg.write_text(reg.read_text(encoding="utf-8").replace(GAMMA, "mr-omega-box"), encoding="utf-8")
    assert run(tmp_path, dead_url(), ["lock", "relock", "mr-omega-box"], paths)[0] == 0
    _reconcile(tmp_path, url, paths)
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert "dropped queued relock qseq=1 (host deleted)" in err
    assert "mr-omega-box" not in out + err


def test_a_db_only_unlock_is_relocked_by_the_next_sync(api, tmp_path):
    """The database holds an unlock the local registry lacks (e.g. a local write failed and the immediate
    best-effort relock of B13:l4 did not reach the API) -> the next sync relocks it."""
    url, admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    body = {"task": "omega", "authorization": "owner ok", "by": "hermes"}
    _http(url, "POST", f"/hosts/{GAMMA}/lock/unlock", body)
    assert _db_state(admin, GAMMA) == "UNLOCKED"
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err
    assert _db_state(admin, GAMMA) == "LOCKED" and "relocked in the database: 1" in out


def test_sync_offline_is_exit_4(tmp_path):
    paths = _setup(tmp_path)
    assert run(tmp_path, dead_url(), ["lock", "sync"], paths)[0] == 4


# ---------------------------------------------------------------- pending purge (rule 10 steps 4-7)


def test_sync_completes_a_pending_purge(api, tmp_path):
    url, admin = api
    paths = _setup(tmp_path)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths, live=True)[0] == 0
    _reconcile(tmp_path, url, paths)
    # B11:b1 / B10:n1: an exception line whose nested fields name the host, another host's text naming it
    _append(
        paths,
        {
            "ts": "2026-12-08T03:00:00Z",
            "action": "exception-update",
            "exception_id": "x",
            "by": "api",
            "fields": {"host": GAMMA, "purpose": "omega"},
        },
    )
    _append(
        paths,
        {
            "ts": "2026-12-08T03:01:00Z",
            "action": "unlock",
            "host": ALPHA,
            "by": "owner",
            "task": f"copy data from {GAMMA} now",
            "authorization": "ok",
            "previous_state": "LOCKED",
        },
    )
    _reconcile(tmp_path, url, paths)
    backups = tmp_path / "state" / "backups" / "ssh_config"
    backups.mkdir(parents=True, exist_ok=True)
    (backups / "000099-20260101T000000.000000Z.bak").write_text(f"Host {GAMMA}\n", encoding="utf-8")
    (backups / "000098-20260101T000000.000000Z.bak").write_text("Host other\n", encoding="utf-8")
    pre = tmp_path / "pre-switch"
    pre.mkdir()
    (pre / "registry.yaml").write_text(f"name: {GAMMA}\n", encoding="utf-8")
    req = __import__("urllib.request").request
    delete = req.Request(f"{url}/v1/hosts/{GAMMA}?force=true", method="DELETE", headers=bearer(RW))
    with req.urlopen(delete, timeout=10) as resp:  # noqa: S310 - local test API
        assert resp.status == 200
    md = Path(paths["server_groups"])  # the owner removes the hand-written prose of the host
    prose = f"### {GAMMA}\n\n- **MAC:** 00:00:5e:00:53:30\n- Storage export for the example cluster.\n\n"
    assert prose in md.read_text(encoding="utf-8")
    md.write_text(md.read_text(encoding="utf-8").replace(prose, ""), encoding="utf-8")
    purge = tmp_path / "state" / "pending-purge.json"
    purge.write_text(json.dumps({"terms": [GAMMA]}), encoding="utf-8")
    os.chmod(purge, 0o600)
    cfg_extra = {"pre_switch_dir": str(pre)}
    cfg = tmp_path / "config.json"
    body = {"state_dir": str(tmp_path / "state"), "paths": paths, "allow_live_write": True, **cfg_extra}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(["lock", "sync"], environ=env, out=out, err=err)
    assert code == 0, err.getvalue()
    assert not purge.exists()
    assert "pre-switch copy retains mentions in 1 files (docs/decommission.md)" in err.getvalue()
    assert GAMMA not in out.getvalue() + err.getvalue()
    for key in ("ssh_config", "ssh_sudo", "llm_registry", "server_groups"):
        assert GAMMA not in Path(paths[key]).read_text(encoding="utf-8"), key
    for name in ("registry.yaml", "audit.log"):
        assert GAMMA not in (Path(paths["lock_dir"]) / name).read_text(encoding="utf-8"), name
    lines = [json.loads(x) for x in _audit_path(paths).read_text(encoding="utf-8").splitlines()]
    assert any(x.get("task") == "copy data from removed-host now" for x in lines)  # other host: scrubbed
    assert not any(x.get("host") == PLACEHOLDER for x in lines)  # the host's own lines: dropped
    assert not any(x.get("previous_task") == "example-old-task" for x in lines)
    assert any((x.get("fields") or {}).get("host") == PLACEHOLDER for x in lines)  # B11:b1 nested fields
    assert not (backups / "000099-20260101T000000.000000Z.bak").exists()
    assert (backups / "000098-20260101T000000.000000Z.bak").exists()
    assert (pre / "registry.yaml").exists()
    assert _cursor(tmp_path)["offset"] == _audit_path(paths).stat().st_size
    reg = lock_registry.parse((Path(paths["lock_dir"]) / "registry.yaml").read_text(encoding="utf-8"))
    assert GAMMA not in [h["name"] for h in reg.hosts]
    assert locksync.local_mentions(_ctx_paths(tmp_path, paths), [GAMMA]) == 0
    code = cli.main(["lock", "sync"], environ=env, out=io.StringIO(), err=io.StringIO())
    assert code == 0


def _ctx_paths(tmp, paths):
    from msm_inventory import config

    cfg = tmp / "config.json"
    ctx = cli.Context(config.load({"MSM_CONFIG": str(cfg)}), {}, io.StringIO(), io.StringIO())
    return ctx


def test_a_failed_purge_keeps_the_pending_file(api, tmp_path):
    url, _admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    purge = tmp_path / "state" / "pending-purge.json"
    purge.write_text(json.dumps({"terms": [GAMMA]}), encoding="utf-8")  # the API still holds the host
    code, _out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1 and "purge" in err and purge.exists()
    assert GAMMA not in err


# ---------------------------------------------------------------- B13 rework


def _delete(url: str, name: str) -> None:
    req = __import__("urllib.request").request
    delete = req.Request(f"{url}/v1/hosts/{name}?force=true", method="DELETE", headers=bearer(RW))
    with req.urlopen(delete, timeout=10) as resp:  # noqa: S310 - local test API
        assert resp.status == 200


def _pending(tmp: Path, terms) -> Path:
    purge = tmp / "state" / "pending-purge.json"
    purge.write_text(json.dumps({"terms": terms}), encoding="utf-8")
    os.chmod(purge, 0o600)
    return purge


P1_LINE = {
    "ts": "2026-12-09T05:00:00Z",
    "action": "unlock",
    "host": ALPHA,
    "by": "owner",
    "task": "omega-p1",
    "authorization": "ok",
    "previous_state": "LOCKED",
}


def test_b13_p1_a_pending_purge_never_moves_the_cursor_over_unpushed_lines(api, tmp_path):
    url, admin = api
    paths = _setup(tmp_path)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths, live=True)[0] == 0
    _reconcile(tmp_path, url, paths)
    _delete(url, GAMMA)
    purge = _pending(tmp_path, [GAMMA])  # owner prose in Server-Groups.md still names the host
    code, out, _err = run(tmp_path, url, ["lock", "sync"], paths, live=True)
    assert code == 1 and "purge: incomplete" in out and purge.exists()
    _append(paths, P1_LINE)  # e.g. a line of the core, after the last push
    code, out, _err = run(tmp_path, url, ["lock", "sync"], paths, live=True)
    assert purge.exists() and "pushed: 1" in out, out
    row = admin.execute("SELECT count(*) FROM lock_audit WHERE task = 'omega-p1'").fetchone()[0]
    assert row == 1


def test_b13_p2_a_purge_waits_while_a_term_is_still_a_db_host(api, tmp_path):
    url, _admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    audit = _audit_path(paths).read_bytes()
    purge = _pending(tmp_path, [GAMMA])  # the delete never happened
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1 and "purge: waiting" in out and purge.exists()
    assert _audit_path(paths).read_bytes() == audit  # the host's own lines are not dropped
    assert "relocked in the database:" in out and GAMMA not in out + err


def test_b13_p2_a_malformed_pending_file_does_not_stop_the_later_steps(api, tmp_path):
    url, _admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    (tmp_path / "state" / "pending-purge.json").write_text("{", encoding="utf-8")
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1 and "pending-purge.json cannot be read" in err
    assert "pushed: 0" in out and "relocked in the database: 0" in out


def test_b13_l3_a_line_the_api_refuses_does_not_stop_the_sync(api, tmp_path):
    url, admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    _append(paths, {**P1_LINE, "task": "tab\there"})
    _http(
        url, "POST", f"/hosts/{GAMMA}/lock/unlock", {"task": "omega", "authorization": "ok", "by": "hermes"}
    )
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1 and "API 422" in err and "tab" not in err
    assert "relocked in the database: 1" in out and _db_state(admin, GAMMA) == "LOCKED"


def test_b13_l3_a_poisoned_queue_entry_is_quarantined_by_sync(api, tmp_path):
    url, _admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    qdir = tmp_path / "state" / "queue"
    qdir.mkdir(parents=True)
    bad = {"qseq": 1, "host": ALPHA, "by": "hermes", "reason": "x\ny", "ts": "2026-12-09T00:00:00Z"}
    good = {"qseq": 2, "host": GAMMA, "by": "hermes", "ts": "2026-12-09T00:00:00Z"}
    (qdir / "relock.jsonl").write_text(json.dumps(bad) + "\n" + json.dumps(good) + "\n", encoding="utf-8")
    code, out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert "quarantined queued relock qseq=1 (API 422)" in err
    assert "queue replayed: 1" in out and not (qdir / "relock.jsonl").read_text(encoding="utf-8")
    assert code == 1  # reported: an entry needs the owner's attention
    code, _out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 0, err


def test_b13_n3_a_key_naming_a_term_is_scrubbed():
    rx = locksync._term_re([GAMMA])  # noqa: SLF001
    line = {"action": "exception-update", "fields": {GAMMA: "omega", "x": [f"to {GAMMA}"]}}
    assert locksync._scrub(line, rx) == {  # noqa: SLF001
        "action": "exception-update",
        "fields": {PLACEHOLDER: "omega", "x": [f"to {PLACEHOLDER}"]},
    }


def test_b13_n3_the_cursor_stays_when_the_api_does_not_account_for_every_line(api, tmp_path, monkeypatch):
    url, _admin = api
    paths = _setup(tmp_path)
    _reconcile(tmp_path, url, paths)
    before = _cursor(tmp_path)
    _append(paths, P1_LINE)
    real = lockops.api_client.Client.request

    def short(self, method, path, body=None, query=None, headers=None):
        if path == "/lock/audit":
            return {"stored": 0, "known": 0}
        return real(self, method, path, body, query, headers)

    monkeypatch.setattr(lockops.api_client.Client, "request", short)
    code, _out, err = run(tmp_path, url, ["lock", "sync"], paths)
    assert code == 1 and "audit push" in err
    assert _cursor(tmp_path) == before


def test_b13_r1_a_queued_relock_all_makes_every_host_pending(tmp_path):
    from msm_inventory import regen
    from msm_inventory.generators import lock_registry as gen

    qdir = tmp_path / "queue"
    qdir.mkdir()
    entry = {"qseq": 1, "all": True, "host": None, "hosts": [], "by": "hermes", "ts": "2026-12-09T00:00:00Z"}
    (qdir / "relock.jsonl").write_text(json.dumps(entry) + "\n", encoding="utf-8")
    pending = regen.pending_relocks(str(tmp_path))
    unlocked = {"state": "UNLOCKED", "unlocked_for": "t", "unlocked_by_text": "a", "unlocked_at": "x"}
    merged = gen.merge_lock_states({ALPHA: unlocked}, {ALPHA: dict(unlocked)}, pending)
    assert merged[ALPHA]["state"] == "LOCKED"
