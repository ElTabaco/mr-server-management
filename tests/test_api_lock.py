"""T16: lock endpoints (plan 1.6 Lock, 1.7, D3, e6, c2-e2) - GET /v1/lock, unlock {task, authorization},
relock {by, reason}, relock-all, POST /v1/lock/audit (idempotent by natural_key, unknown host ->
host_id NULL), POST /v1/lock/audit/known. Every change: host_lock + lock_audit row with a new seq in ONE
transaction (msm_lock_change), answer {state, lock_seq}. The API runs as msm_app."""

import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, RW, bearer, make_client

from msm_inventory.parsers.lock_audit import natural_key

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
UNLOCK = {"task": "example-maintenance", "authorization": "Owner: ok für Wartung ✓ (2026-12-08)"}


@pytest.fixture
def env(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def _post(client, path, body=None, token=RW):
    return client.post(f"/v1{path}", json=body if body is not None else {}, headers=bearer(token))


def _lock_row(admin, name):
    return admin.execute(
        "SELECT l.state, l.unlocked_for, l.unlocked_by_text, l.unlocked_at_text, l.lock_seq FROM host_lock l"
        " JOIN host h ON h.id = l.host_id WHERE h.name = %s",
        (name,),
    ).fetchone()


def _audit(admin, seq):
    return admin.execute(
        "SELECT action, host_text, by_user, task, authorization_text, previous_state, previous_task, details,"
        " key_order, source, natural_key, h.name FROM lock_audit a LEFT JOIN host h ON h.id = a.host_id"
        " WHERE seq = %s",
        (seq,),
    ).fetchone()


def _max_seq(admin) -> int:
    return admin.execute("SELECT max(seq) FROM lock_audit").fetchone()[0]


# ---------------------------------------------------------------- read


def test_get_lock_lists_every_host_state(env):
    client, _ = env
    r = client.get("/v1/lock", headers=bearer(RO))
    assert r.status_code == 200
    body = r.json()
    assert body["default_state"] == "LOCKED"
    states = {h["host"]: h["state"] for h in body["hosts"]}
    assert states == {h["name"]: h["lock"]["state"] for h in EXPECTED["hosts"]}
    alpha = next(h for h in body["hosts"] if h["host"] == "mr-alpha-server")
    assert alpha["unlocked_for"] == "example-task" and alpha["lock_seq"] > 0


# ---------------------------------------------------------------- refusals


@pytest.mark.parametrize(
    "body",
    [
        {},
        {"task": "t"},
        {"authorization": "a"},
        {"task": " ", "authorization": "a"},
        {"task": "t", "authorization": ""},
    ],
)
def test_unlock_needs_task_and_authorization(env, body):
    client, admin = env
    before = _max_seq(admin)
    r = _post(client, "/hosts/mr-gamma-nas/lock/unlock", body)
    assert r.status_code == 422
    assert _lock_row(admin, "mr-gamma-nas")[0] == "LOCKED" and _max_seq(admin) == before


def test_ro_token_403_and_unknown_host_404(env):
    client, _ = env
    assert _post(client, "/hosts/mr-gamma-nas/lock/unlock", UNLOCK, token=RO).status_code == 403
    assert _post(client, "/lock/relock-all", {"by": "hermes"}, token=RO).status_code == 403
    assert _post(client, "/lock/audit", {"lines": []}, token=RO).status_code == 403
    for path, body in (
        ("/hosts/mr-omega-nas/lock/unlock", UNLOCK),
        ("/hosts/mr-omega-nas/lock/relock", {"by": "hermes"}),
    ):
        r = _post(client, path, body)
        assert r.status_code == 404 and r.json() == {"error": "host-not-found"}


def test_unlock_refuses_control_characters_and_secret_shapes(env):
    client, admin = env
    token = "ghp_" + "Ab1" * 12
    for body in ({**UNLOCK, "task": "a\nb"}, {**UNLOCK, "authorization": token}):
        r = _post(client, "/hosts/mr-gamma-nas/lock/unlock", body)
        assert r.status_code == 422 and token not in r.text
    assert _lock_row(admin, "mr-gamma-nas")[0] == "LOCKED"


# ---------------------------------------------------------------- unlock / relock


def test_unlock_writes_state_and_verbatim_audit_row_in_one_step(env):
    client, admin = env
    before = _max_seq(admin)
    r = _post(client, "/hosts/mr-gamma-nas/lock/unlock", UNLOCK)
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["state"] == "UNLOCKED" and body["lock_seq"] > before
    state, unlocked_for, by_text, at_text, seq = _lock_row(admin, "mr-gamma-nas")
    assert (state, unlocked_for, by_text, seq) == (
        "UNLOCKED",
        UNLOCK["task"],
        UNLOCK["authorization"],
        body["lock_seq"],
    )
    row = _audit(admin, seq)
    assert row[:7] == (
        "unlock",
        "mr-gamma-nas",
        "api",
        UNLOCK["task"],
        UNLOCK["authorization"],
        "LOCKED",
        None,
    )
    assert row[9] == "api" and row[11] == "mr-gamma-nas"
    line = body["line"]
    assert line == {
        "ts": at_text,
        "action": "unlock",
        "host": "mr-gamma-nas",
        "by": "api",
        "task": UNLOCK["task"],
        "authorization": UNLOCK["authorization"],
        "previous_state": "LOCKED",
    }
    assert list(line) == row[8] and body["natural_key"] == row[10] == natural_key(line, 1)
    metrics = client.get("/metrics").text
    assert "msm_hosts_unlocked 2.0" in metrics  # alpha (fixture) + gamma


def test_unlock_by_alias_and_seq_increases(env):
    client, admin = env
    first = _post(client, "/hosts/delta-server/lock/unlock", UNLOCK).json()
    second = _post(client, "/hosts/mr-delta/lock/unlock", {**UNLOCK, "task": "second", "by": "owner"}).json()
    assert second["lock_seq"] > first["lock_seq"]
    assert _lock_row(admin, "mr-delta-server")[:2] == ("UNLOCKED", "second")
    assert _audit(admin, second["lock_seq"])[2] == "owner"


def test_relock_clears_unlocked_fields(env):
    client, admin = env
    before = _lock_row(admin, "mr-alpha-server")
    r = _post(client, "/hosts/mr-alpha/lock/relock", {"by": "hermes", "reason": "maintenance done"})
    assert r.status_code == 200, r.text
    assert r.json()["state"] == "LOCKED" and r.json()["lock_seq"] > before[4]
    assert _lock_row(admin, "mr-alpha-server") == ("LOCKED", None, None, None, r.json()["lock_seq"])
    row = _audit(admin, r.json()["lock_seq"])
    assert row[:7] == ("relock", "mr-alpha-server", "hermes", None, None, "UNLOCKED", "example-task")
    assert row[7] == {"reason": "maintenance done"}
    assert "msm_hosts_unlocked 0.0" in client.get("/metrics").text


def test_relock_of_a_locked_host_is_a_no_op(env):
    client, admin = env
    before, seq = _lock_row(admin, "mr-gamma-nas"), _max_seq(admin)
    r = _post(client, "/hosts/mr-gamma-nas/lock/relock", {"by": "lock-sync"})
    assert r.status_code == 200 and r.json()["state"] == "LOCKED" and r.json()["changed"] is False
    assert _lock_row(admin, "mr-gamma-nas") == before and _max_seq(admin) == seq
    assert _post(client, "/hosts/mr-gamma-nas/lock/relock", {"by": " "}).status_code == 422


def test_relock_all(env):
    client, admin = env
    _post(client, "/hosts/mr-gamma-nas/lock/unlock", UNLOCK)
    r = _post(client, "/lock/relock-all", {"by": "hermes", "reason": "end of window"})
    assert r.status_code == 200, r.text
    assert sorted(x["host"] for x in r.json()["relocked"]) == ["mr-alpha-server", "mr-gamma-nas"]
    assert admin.execute("SELECT count(*) FROM host_lock WHERE state = 'UNLOCKED'").fetchone()[0] == 0
    for x in r.json()["relocked"]:
        row = _audit(admin, x["lock_seq"])
        assert (row[0], row[2], row[5], row[7]["all"]) == ("relock", "hermes", "UNLOCKED", True)
    again = _post(client, "/lock/relock-all", {"by": "hermes"})
    assert again.status_code == 200 and again.json()["relocked"] == []


# ---------------------------------------------------------------- audit push / known


def _line(host, ts="2026-12-08T10:00:00Z", action="relock"):
    return {"ts": ts, "action": action, "host": host, "by": "hermes", "previous_state": "UNLOCKED"}


def test_audit_push_is_idempotent_and_keeps_unknown_hosts(env):
    client, admin = env
    known_line, orphan = _line("mr-beta"), _line("mr-omega-box", ts="2026-12-08T11:00:00Z")
    lines = [
        {"line": known_line, "natural_key": natural_key(known_line, 1)},
        {"line": known_line, "natural_key": natural_key(known_line, 2)},  # the 2nd identical line
        {"line": orphan, "natural_key": natural_key(orphan, 1)},
    ]
    count = admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0]
    state = _lock_row(admin, "mr-beta-server")
    r = _post(client, "/lock/audit", {"lines": lines})
    assert r.status_code == 200 and r.json() == {"stored": 3, "known": 0}
    r = _post(client, "/lock/audit", {"lines": lines})
    assert r.status_code == 200 and r.json() == {"stored": 0, "known": 3}
    assert admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0] == count + 3
    rows = admin.execute(
        "SELECT a.host_text, h.name, a.source, a.key_order FROM lock_audit a"
        " LEFT JOIN host h ON h.id = a.host_id WHERE a.natural_key = ANY(%s) ORDER BY a.seq",
        ([x["natural_key"] for x in lines],),
    ).fetchall()
    assert rows == [
        ("mr-beta", "mr-beta-server", "local", list(known_line)),
        ("mr-beta", "mr-beta-server", "local", list(known_line)),
        ("mr-omega-box", None, "local", list(orphan)),
    ]
    assert _lock_row(admin, "mr-beta-server") == state  # a pushed line never changes the lock state


def test_audit_push_refuses_bad_lines_atomically(env):
    client, admin = env
    good = _line("mr-beta")
    count = admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0]
    for bad in (
        {"line": good, "natural_key": "0" * 64 + ":1"},  # key does not belong to the line
        {"line": {"action": "relock"}, "natural_key": natural_key({"action": "relock"}, 1)},  # no ts
        {"line": good, "natural_key": natural_key(good, 1), "extra": 1},
    ):
        r = _post(
            client, "/lock/audit", {"lines": [{"line": good, "natural_key": natural_key(good, 1)}, bad]}
        )
        assert r.status_code == 422, bad
    assert admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0] == count


def test_audit_known_returns_exactly_the_stored_subset(env):
    client, admin = env
    stored = [r[0] for r in admin.execute("SELECT natural_key FROM lock_audit ORDER BY seq LIMIT 3")]
    missing = [natural_key(_line("mr-beta", ts=f"2026-12-0{i}T00:00:00Z"), 1) for i in range(1, 3)]
    r = _post(client, "/lock/audit/known", {"natural_keys": [missing[0], *stored, missing[1]]})
    assert r.status_code == 200 and r.json() == {"known": stored}
    assert _post(client, "/lock/audit/known", {"natural_keys": "x"}).status_code == 422
    assert _post(client, "/lock/audit/known", {"natural_keys": ["x"] * 20001}).status_code == 422


# ---------------------------------------------------------------- B9 rework (r4, r6-r9)


def _count(admin) -> int:
    return admin.execute("SELECT count(*) FROM lock_audit").fetchone()[0]


TOKEN = "ghp_" + "Ab1" * 12  # vendor token shape, built at run time


@pytest.mark.parametrize(
    "extra",
    [
        {"note": TOKEN},  # secret-shaped value: only secret_guard catches it (check_text passes)
        {"note": "a\x07b"},  # a control character (B16-D1: a line feed in a free-text value is data)
        {"host": "mr-beta\nx"},  # a multi-line identifier value
        {"nested": {"deeper": [TOKEN]}},
        {"note": "x", "detail": {"api_secret": "plain"}},  # secret-named key
    ],
)
def test_audit_push_refuses_secret_shaped_or_multi_line_lines(env, extra):
    """B9:r4a: a secret-shaped or multi-line pushed line -> 422, nothing stored, never echoed. The natural key
    is valid, so a no-op secret_guard.check in _check_line would store the line (mutation bites)."""
    client, admin = env
    line = {**_line("mr-beta"), **extra}
    good = _line("mr-gamma-nas")
    before = _count(admin)
    body = {
        "lines": [
            {"line": good, "natural_key": natural_key(good, 1)},
            {"line": line, "natural_key": natural_key(line, 1)},
        ]
    }
    r = _post(client, "/lock/audit", body)
    assert r.status_code == 422 and r.json()["error"] == "invalid-audit", r.text
    assert TOKEN not in r.text and "plain" not in r.text
    assert _count(admin) == before


@pytest.mark.parametrize("key", [TOKEN, "a\nb", "x\u200by"])
def test_audit_push_checks_line_keys_without_echo(env, key):
    """B9:r6: line keys are text-checked; a bad or secret-shaped key is reported at the parent path."""
    client, admin = env
    line = {**_line("mr-beta"), "detail": {key: "x"}}
    before = _count(admin)
    r = _post(client, "/lock/audit", {"lines": [{"line": line, "natural_key": natural_key(line, 1)}]})
    assert r.status_code == 422, r.text
    assert key not in r.text and TOKEN not in r.text
    assert _count(admin) == before


def test_unknown_body_keys_are_not_echoed(env):
    """B9:r6: pydantic's extra_forbidden loc would echo the key - the path names a fixed token instead."""
    client, _ = env
    r = _post(client, "/hosts/mr-gamma-nas/lock/unlock", {**UNLOCK, TOKEN: 1})
    assert r.status_code == 422 and TOKEN not in r.text
    r = _post(client, "/lock/audit", {"lines": [{"line": {}, "natural_key": "x", TOKEN: 1}]})
    assert r.status_code == 422 and TOKEN not in r.text


@pytest.mark.parametrize("field", ["task", "authorization"])
@pytest.mark.parametrize("text", ["\u200b", "---", " . "])
def test_unlock_needs_a_letter_or_digit(env, field, text):
    """B9:r9: task / authorization without any letter or digit -> 422."""
    client, admin = env
    before = _count(admin)
    r = _post(client, "/hosts/mr-gamma-nas/lock/unlock", {**UNLOCK, field: text})
    assert r.status_code == 422
    assert _lock_row(admin, "mr-gamma-nas")[0] == "LOCKED" and _count(admin) == before


def test_exactly_one_journal_row_per_lock_change(env):
    """B9:r4b: unlock, relock and relock-all write exactly one lock_audit row per changed host."""
    client, admin = env
    before = _count(admin)
    assert _post(client, "/hosts/mr-gamma-nas/lock/unlock", UNLOCK).status_code == 200
    assert _count(admin) == before + 1
    assert _post(client, "/hosts/mr-gamma-nas/lock/relock", {"by": "hermes"}).status_code == 200
    assert _count(admin) == before + 2
    assert _post(client, "/hosts/mr-gamma-nas/lock/relock", {"by": "hermes"}).json()["changed"] is False
    assert _count(admin) == before + 2
    _post(client, "/hosts/mr-beta/lock/unlock", UNLOCK)
    r = _post(client, "/lock/relock-all", {"by": "hermes"})
    assert len(r.json()["relocked"]) == 2  # alpha (fixture) + beta
    assert _count(admin) == before + 3 + 2


def test_unlock_of_an_unlocked_host_records_previous_task(env):
    """B9:r4c: re-unlocking an UNLOCKED host carries previous_state UNLOCKED and the previous task."""
    client, admin = env
    r = _post(client, "/hosts/mr-alpha-server/lock/unlock", {**UNLOCK, "task": "next-task"})
    assert r.status_code == 200, r.text
    line = r.json()["line"]
    assert (line["previous_state"], line["previous_task"]) == ("UNLOCKED", "example-task")
    assert list(line)[-2:] == ["previous_state", "previous_task"]
    row = _audit(admin, r.json()["lock_seq"])
    assert (row[5], row[6]) == ("UNLOCKED", "example-task")
    assert _lock_row(admin, "mr-alpha-server")[:2] == ("UNLOCKED", "next-task")


def test_natural_key_n_skips_a_gap(env, monkeypatch):
    """B9:r7: a pushed digest:2 without digest:1 must not make the identical API line collide."""
    from msm_api.routes import lock as lock_route

    client, admin = env
    ts = "2026-12-08T12:00:00Z"
    monkeypatch.setattr(lock_route, "_ts", lambda: ts)
    line = {
        "ts": ts,
        "action": "unlock",
        "host": "mr-gamma-nas",
        "by": "api",
        "task": UNLOCK["task"],
        "authorization": UNLOCK["authorization"],
        "previous_state": "LOCKED",
    }
    r = _post(client, "/lock/audit", {"lines": [{"line": line, "natural_key": natural_key(line, 2)}]})
    assert r.json() == {"stored": 1, "known": 0}
    r = _post(client, "/hosts/mr-gamma-nas/lock/unlock", UNLOCK)
    assert r.status_code == 200, r.text
    assert r.json()["natural_key"] == natural_key(line, 3)


def test_relock_all_is_best_effort_per_host(env, monkeypatch):
    """B9:r8: one failing host (a database error inside its step, or a vanished host) is reported in the
    result list; every other host is relocked and journaled; the route never answers host-not-found."""
    import psycopg

    from msm_api.routes import lock as lock_route

    client, admin = env
    _post(client, "/hosts/mr-beta/lock/unlock", UNLOCK)
    _post(client, "/hosts/mr-gamma-nas/lock/unlock", UNLOCK)
    real = lock_route._relock

    def flaky(conn, hid, name, *args, **kwargs):
        if name == "mr-beta-server":
            conn.execute("SELECT 1 / 0")  # aborts the transaction unless the step runs in a savepoint
        if name == "mr-gamma-nas":
            raise psycopg.errors.NoDataFound("host vanished")
        return real(conn, hid, name, *args, **kwargs)

    monkeypatch.setattr(lock_route, "_relock", flaky)
    before = _count(admin)
    r = _post(client, "/lock/relock-all", {"by": "hermes"})
    assert r.status_code == 200, r.text
    result = {x["host"]: x for x in r.json()["relocked"]}
    assert result["mr-alpha-server"]["changed"] is True and result["mr-alpha-server"]["state"] == "LOCKED"
    assert result["mr-beta-server"]["changed"] is False and result["mr-beta-server"]["error"]
    assert result["mr-gamma-nas"]["changed"] is False and result["mr-gamma-nas"]["error"] == "host-not-found"
    assert _count(admin) == before + 1
    assert _lock_row(admin, "mr-alpha-server")[0] == "LOCKED"
    assert _lock_row(admin, "mr-beta-server")[0] == "UNLOCKED"


def test_b16_d1_a_multi_line_free_text_value_is_stored_verbatim(env):
    """B16-D1 (b): real audit.log lines carry owner texts with a JSON-escaped line feed; they are data."""
    client, admin = env
    line = {
        **_line("mr-beta"),
        "action": "unlock",
        "authorization": "first line\nsecond line",
        "note": "a\nb",
    }
    r = _post(client, "/lock/audit", {"lines": [{"line": line, "natural_key": natural_key(line, 1)}]})
    assert r.status_code == 200 and r.json() == {"stored": 1, "known": 0}, r.text
    row = admin.execute(
        "SELECT authorization_text, details FROM lock_audit WHERE natural_key = %s", (natural_key(line, 1),)
    ).fetchone()
    assert row == ("first line\nsecond line", {"note": "a\nb"})
