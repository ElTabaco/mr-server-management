"""T26: server-lock registry generator (plan 1.7 rules 2, 3, 7; 1.5 registry value; 2.1 T26).

render_lock_registry(snapshot) is server-lock's dump() byte for byte; merge_lock_states applies LOCKED-wins;
write_lock_registry takes <lock_dir>/.lock, re-reads the CURRENT local file inside the lock, enforces the name
floors and default_state, re-parses its output and writes atomically. Every path is under tmp_path.
"""

import copy
import fcntl
import json
import threading
import time
from pathlib import Path

import pytest

from msm_inventory.generators import RenderError
from msm_inventory.generators.lock_registry import (
    merge_lock_states,
    render_lock_registry,
    write_lock_registry,
)
from msm_inventory.parsers import lock_registry as parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
GOLDEN = (FIX / "registry.yaml").read_text(encoding="utf-8")
L = {"state": "LOCKED", "unlocked_for": None, "unlocked_by_text": None, "unlocked_at": None}


def U(task="t1", by="owner", at="2026-01-03T10:00:00Z"):  # noqa: N802
    return {"state": "UNLOCKED", "unlocked_for": task, "unlocked_by_text": by, "unlocked_at": at}


def _snap(**mutate) -> dict:
    return copy.deepcopy(EXPECTED) | mutate


def _host(snap, name) -> dict:
    return next(h for h in snap["hosts"] if h["name"] == name)


@pytest.fixture
def lock_dir(tmp_path):
    d = tmp_path / "server-lock"
    d.mkdir()
    (d / "registry.yaml").write_text(GOLDEN, encoding="utf-8")
    return d


def _write(lock_dir, snap, **kw):
    return write_lock_registry(lock_dir, snap, state_dir=lock_dir.parent / "state", **kw)


def _states(lock_dir) -> dict:
    reg = parser.parse((lock_dir / "registry.yaml").read_text(encoding="utf-8"))
    return {h["name"]: h["state"] for h in reg.hosts}


# ---------------------------------------------------------------- render


def test_render_of_the_expected_snapshot_is_byte_equal_to_the_fixture():
    assert render_lock_registry(EXPECTED) == GOLDEN


def test_render_without_exceptions_and_hosts_reparses():
    snap = _snap(hosts=[], lock_exceptions=[])
    text = render_lock_registry(snap)
    reg = parser.parse(text)
    assert reg.hosts == [] and reg.exceptions == [] and text.endswith("\n")


def test_a_value_with_space_hash_is_a_render_error_and_nothing_is_written(lock_dir):
    snap = _snap()
    _host(snap, "mr-gamma-nas")["lock"]["extra"] = {"note": "rack 2 #3"}
    _host(snap, "mr-gamma-nas")["lock"]["extra_order"] = ["note"]
    with pytest.raises(RenderError):
        render_lock_registry(snap)
    with pytest.raises(RenderError):
        _write(lock_dir, snap)
    assert (lock_dir / "registry.yaml").read_text(encoding="utf-8") == GOLDEN


def test_an_exception_field_the_parser_cannot_read_back_is_a_render_error():
    snap = _snap()
    exc = snap["lock_exceptions"][2]
    exc["fields"]["bad-key"] = "x"
    exc["field_order"].append("bad-key")
    with pytest.raises(RenderError):
        render_lock_registry(snap)


def test_default_state_other_than_locked_is_a_render_error(lock_dir):
    snap = _snap(settings={"lock.version": 1, "lock.default_state": "UNLOCKED"})
    with pytest.raises(RenderError):
        render_lock_registry(snap)
    with pytest.raises(RenderError):
        _write(lock_dir, snap)


# ---------------------------------------------------------------- merge (plan 1.7 rule 3)


@pytest.mark.parametrize(
    ("local", "db", "pending", "want"),
    [
        (L, L, False, L),
        (L, U(), False, L),  # stale snapshot UNLOCKED vs local LOCKED
        (U(), L, False, L),
        (U("t1", "me", "x"), U("t1", "db", "y"), False, U("t1", "me", "x")),  # same task: local values kept
        (U("t1"), U("t2"), False, L),  # any other mismatch
        (None, U(), False, L),  # absent locally
        (None, L, False, L),
        (U(), U(), True, L),  # pending relock
        (L, U(), True, L),
        (
            U(None),
            U(None),
            False,
            L,
        ),  # B10:m1: two unlocks without a task text are not the same authorization
        (U(""), U(""), False, L),
        (U("  "), U("  "), False, L),
        (U(7), U(7), False, L),  # a non-string task
        (U() | {"aliases": ["a"]}, U() | {"aliases": ["b"]}, False, L),  # B10:m2: identity changed -> LOCKED
        (U() | {"ip": "192.0.2.1"}, U() | {"ip": "192.0.2.2"}, False, L),
    ],
)
def test_merge_truth_table(local, db, pending, want):
    out = merge_lock_states({} if local is None else {"h": local}, {"h": db}, ["h"] if pending else [])
    assert out == {"h": want}


def test_merge_never_unlocks_any_locally_locked_host():
    for db in (L, U(), U("other")):
        for pending in ([], ["h"]):
            assert merge_lock_states({"h": L}, {"h": db}, pending)["h"]["state"] == "LOCKED"


# ---------------------------------------------------------------- write: merge, floors, flock


def test_write_regenerates_the_fixture_unchanged(lock_dir):
    assert _write(lock_dir, _snap()) == "unchanged"


def test_stale_snapshot_unlocked_against_local_locked_stays_locked(lock_dir):
    snap = _snap()
    _host(snap, "mr-gamma-nas")["lock"] |= U()
    assert _write(lock_dir, snap) == "unchanged"
    assert _states(lock_dir)["mr-gamma-nas"] == "LOCKED"


def test_a_pending_relock_locks_the_host(lock_dir):
    _write(lock_dir, _snap(), pending=["mr-alpha-server"])
    assert _states(lock_dir)["mr-alpha-server"] == "LOCKED"
    host = next(
        h
        for h in parser.parse((lock_dir / "registry.yaml").read_text()).hosts
        if h["state"] == "LOCKED" and h["name"] == "mr-alpha-server"
    )
    assert host["unlocked_for"] is None and host["note"] == "example maintenance window"


def test_a_name_missing_from_the_output_is_refused_unless_allowed(lock_dir):
    snap = _snap()
    snap["hosts"] = [h for h in snap["hosts"] if h["name"] != "mr-zeta-device"]
    with pytest.raises(RenderError):
        _write(lock_dir, snap)
    assert (lock_dir / "registry.yaml").read_text(encoding="utf-8") == GOLDEN
    assert _write(lock_dir, snap, allowed_removals=["mr-zeta-device"]) == "written"
    assert "mr-zeta-device" not in _states(lock_dir)


def test_a_renamed_host_is_written_locked_under_its_new_name(lock_dir):
    snap = _snap()
    _host(snap, "mr-alpha-server")["name"] = "mr-lambda-box"  # UNLOCKED in the DB and (old name) locally
    with pytest.raises(RenderError):
        _write(lock_dir, snap)
    assert _write(lock_dir, snap, renames={"mr-alpha-server": "mr-lambda-box"}) == "written"
    states = _states(lock_dir)
    assert "mr-alpha-server" not in states and states["mr-lambda-box"] == "LOCKED"


def test_the_generator_waits_for_the_flock_and_merges_the_relock_made_meanwhile(lock_dir):
    held = threading.Event()
    done = []

    def relocker():
        with open(lock_dir / ".lock", "a+") as fh:
            fcntl.flock(fh, fcntl.LOCK_EX)
            held.set()
            time.sleep(0.3)
            text = (lock_dir / "registry.yaml").read_text(encoding="utf-8")
            text = text.replace(
                '    state: "UNLOCKED"\n    unlocked_for: "example-task"\n'
                '    unlocked_by_text: "Freigabe für Wartung – ok ✓"\n'
                '    unlocked_at: "2026-01-03T10:00:00Z"\n',
                '    state: "LOCKED"\n    unlocked_for: null\n'
                "    unlocked_by_text: null\n    unlocked_at: null\n",
            )
            (lock_dir / "registry.yaml").write_text(text, encoding="utf-8")
            done.append(time.monotonic())
            fcntl.flock(fh, fcntl.LOCK_UN)

    t = threading.Thread(target=relocker)
    t.start()
    held.wait(5)
    _write(lock_dir, _snap())  # the snapshot still says UNLOCKED
    finished = time.monotonic()
    t.join()
    assert done and finished >= done[0]
    assert _states(lock_dir)["mr-alpha-server"] == "LOCKED"


def test_an_unparseable_local_file_is_a_render_error(lock_dir):
    (lock_dir / "registry.yaml").write_text("version: 2\n", encoding="utf-8")
    with pytest.raises(RenderError):
        _write(lock_dir, _snap())
    assert (lock_dir / "registry.yaml").read_text(encoding="utf-8") == "version: 2\n"


def test_a_missing_local_file_writes_every_host_locked(tmp_path):
    d = tmp_path / "fresh"
    d.mkdir()
    assert write_lock_registry(d, _snap(), state_dir=tmp_path / "state") == "written"
    assert set(_states(d).values()) == {"LOCKED"}


# ---------------------------------------------------------------- B10 rework (k1, m2, m3)


@pytest.mark.parametrize(
    "key",
    [
        "default_state",
        "version",
        "hosts",
        "exceptions",
        "name",
        "state",
        "unlocked_for",
        "ip",
        "State",
        "a b",
    ],
)
def test_a_reserved_or_invalid_lock_extra_key_is_a_render_error(key):
    snap = _snap()
    lock = _host(snap, "mr-alpha-server")["lock"]
    lock["extra"] = {key: "UNLOCKED"}
    lock["extra_order"] = [key]
    with pytest.raises(RenderError):
        render_lock_registry(snap)


@pytest.mark.parametrize("key", ["default_state", "version", "hosts", "exceptions", "id", "Purpose", "x-y"])
def test_a_reserved_or_invalid_exception_field_key_is_a_render_error(key):
    snap = _snap()
    exc = snap["lock_exceptions"][0]
    exc["fields"] = {**exc["fields"], key: "x"}
    exc["field_order"] = [*exc["field_order"], key]
    with pytest.raises(RenderError):
        render_lock_registry(snap)


@pytest.mark.parametrize("state", ["unlocked", True, None, "LOCKED "])
def test_render_refuses_a_lock_state_other_than_locked_or_unlocked(state):
    snap = _snap()
    _host(snap, "mr-gamma-nas")["lock"]["state"] = state
    with pytest.raises(RenderError):
        render_lock_registry(snap)


@pytest.mark.parametrize("what", ["alias", "ip"])
def test_render_refuses_a_name_alias_or_ip_used_by_two_entries(what):
    snap = _snap()
    gamma = _host(snap, "mr-gamma-nas")
    if what == "alias":
        gamma["aliases"] = ["mr-beta"]  # mr-beta-server's alias
    else:
        beta_ip = _host(snap, "mr-beta-server")["interfaces"][0]["ip"]
        for n in gamma["interfaces"]:
            n["ip"] = beta_ip
    with pytest.raises(RenderError):
        render_lock_registry(snap)


def test_a_held_registry_lock_times_out_with_a_render_error(lock_dir):
    with open(lock_dir / ".lock", "a+") as fh:
        fcntl.flock(fh, fcntl.LOCK_EX)
        start = time.monotonic()
        with pytest.raises(RenderError, match="lock"):
            _write(lock_dir, _snap(), lock_timeout=0.3)
        assert time.monotonic() - start < 3
    assert (lock_dir / "registry.yaml").read_text(encoding="utf-8") == GOLDEN


def test_io_refusals_are_render_errors(tmp_path, lock_dir):
    with pytest.raises(RenderError):
        write_lock_registry(tmp_path / "missing", _snap(), state_dir=tmp_path / "state")
    (lock_dir / "registry.yaml").write_bytes(b"version: 1\n\xff\xfe\n")
    with pytest.raises(RenderError):
        _write(lock_dir, _snap())


def test_the_lock_file_path_is_checked_before_it_is_opened(tmp_path, monkeypatch):
    from msm_inventory import safety
    from msm_inventory.generators import lock_registry as gen

    def refuse(path, *, live=False):
        raise safety.LiveWriteBlocked(path, "write")

    monkeypatch.setattr(gen.safety, "check_write_target", refuse)
    d = tmp_path / "fresh"
    d.mkdir()
    with pytest.raises(safety.LiveWriteBlocked):
        write_lock_registry(d, _snap(), state_dir=tmp_path / "state")
    assert not (d / ".lock").exists()


def test_only_write_lock_registry_writes_the_registry():
    """B10:m2: render_lock_registry renders as stored (golden/compare only); no src module calls it."""
    src = Path(__file__).resolve().parent.parent / "src"
    callers = [
        p
        for p in src.rglob("*.py")
        if "render_lock_registry(" in p.read_text(encoding="utf-8") and p.name != "lock_registry.py"
    ]
    assert callers == []
