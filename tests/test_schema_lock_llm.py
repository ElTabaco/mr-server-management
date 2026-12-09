"""T06: migrations/0002_lock_llm.sql - lock, LLM, backup tables and settings (plan 1.2, c3-a1)."""

import json

import factories as f
import psycopg
import pytest
from psycopg import errors
from psycopg.types.json import Jsonb


@pytest.fixture
def db(fresh_db):
    with f.migrated(fresh_db) as conn:
        yield conn


NK = "a" * 64 + ":1"


def _audit(conn, host_id, host_text, natural_key=NK, **cols):
    base = {
        "ts_text": "2026-01-01T00:00:00Z",
        "action": "unlock",
        "source": "import",
        "natural_key": natural_key,
    }
    return f._insert(conn, "lock_audit", base | {"host_id": host_id, "host_text": host_text} | cols, "seq")


def _setting(conn, key):
    return conn.execute("SELECT value FROM setting WHERE key = %s", (key,)).fetchone()[0]


# ---------------------------------------------------------------- host_lock


def test_locked_iff_unlocked_fields_are_null(db):
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation):
        db.execute(
            "INSERT INTO host_lock (host_id, state, unlocked_for) VALUES (%s, 'LOCKED', 'example-task')",
            (hid,),
        )
    with pytest.raises(errors.CheckViolation):
        db.execute("INSERT INTO host_lock (host_id, state) VALUES (%s, 'UNLOCKED')", (hid,))
    with pytest.raises(errors.CheckViolation):
        db.execute("INSERT INTO host_lock (host_id, state) VALUES (%s, 'OPEN')", (hid,))
    line = {"ts_text": "2026-01-01T00:00:00Z", "action": "unlock", "source": "api", "natural_key": NK}
    with pytest.raises(errors.CheckViolation):  # LOCKED must not carry unlocked_* fields
        db.execute(
            "SELECT * FROM msm_lock_change(%s, 'LOCKED', 'example-task', NULL, NULL, %s)", (hid, Jsonb(line))
        )
    state, seq = db.execute(
        "SELECT * FROM msm_lock_change(%s, 'UNLOCKED', 'example-task', 'owner', '2026-01-01T00:00:00Z', %s)",
        (hid, Jsonb(line)),
    ).fetchone()
    assert state == "UNLOCKED"
    relock = line | {"action": "relock", "natural_key": "b" * 64 + ":1"}
    state, seq2 = db.execute(
        "SELECT * FROM msm_lock_change(%s, 'LOCKED', NULL, NULL, NULL, %s)", (hid, Jsonb(relock))
    ).fetchone()
    assert (state, seq2 > seq) == ("LOCKED", True)
    assert db.execute("SELECT state, lock_seq FROM host_lock").fetchone() == ("LOCKED", seq2)


# ---------------------------------------------------------------- cascades


def test_host_delete_cascades_lock_llm_events_lanes_and_keeps_unrelated_exceptions(db):
    beta = f.host(db, "mr-beta-server")
    delta = f.host(db, "mr-delta-server")
    db.execute("INSERT INTO host_lock (host_id, state) VALUES (%s, 'LOCKED')", (beta,))
    db.execute(
        "INSERT INTO llm_server (host_id, record_name, model) VALUES (%s, 'mr-beta-server', 'm')", (beta,)
    )
    f.event(db, beta, kind="note")
    for ex in ("example-review", "example-general"):
        db.execute(
            "INSERT INTO lock_exception (id, fields, field_order) VALUES (%s, %s, %s)",
            (ex, Jsonb({"purpose": "x"}), ["purpose"]),
        )
    db.execute(
        "INSERT INTO lock_exception_lane (exception_id, lane, host_id, keys)"
        " VALUES ('example-review', 'preferred', %s, %s),"
        " ('example-review', 'fallback', %s, %s)",
        (beta, ["preferred_for_review"], delta, ["fallback_for_review"]),
    )
    db.execute("DELETE FROM host WHERE id = %s", (beta,))
    for table in ("host_lock", "llm_server", "event", "lock_exception_lane"):
        query = f"SELECT count(*) FROM {table} WHERE host_id = %s"  # noqa: S608
        assert db.execute(query, (beta,)).fetchone()[0] == 0
    assert {r[0] for r in db.execute("SELECT id FROM lock_exception")} == {
        "example-review",
        "example-general",
    }
    assert db.execute("SELECT count(*) FROM lock_exception_lane").fetchone()[0] == 1


def test_audit_rows_keep_host_text_with_host_id_null(db):
    hid = f.host(db, "mr-alpha-server")
    seq = _audit(db, hid, "mr-alpha-server")
    db.execute("DELETE FROM host WHERE id = %s", (hid,))
    assert db.execute("SELECT host_id, host_text FROM lock_audit WHERE seq = %s", (seq,)).fetchone() == (
        None,
        "mr-alpha-server",
    )


def test_audit_natural_key_is_unique_and_well_formed(db):
    _audit(db, None, "mr-omega-device")
    with pytest.raises(errors.UniqueViolation):
        _audit(db, None, "mr-omega-device")
    _audit(db, None, "mr-omega-device", natural_key="a" * 64 + ":2")
    for bad in ("x:1", "a" * 64, "A" * 64 + ":1", "a" * 64 + ":0x"):
        with pytest.raises(errors.CheckViolation):
            _audit(db, None, "h", natural_key=bad)
    with pytest.raises(errors.CheckViolation):
        _audit(db, None, "h", natural_key="b" * 64 + ":1", source="elsewhere")


def test_audit_seq_is_increasing(db):
    first = _audit(db, None, "h", natural_key="c" * 64 + ":1")
    second = _audit(db, None, "h", natural_key="c" * 64 + ":2")
    assert second > first


# ---------------------------------------------------------------- llm_server


def test_llm_checklist_must_be_booleans(db):
    hid = f.host(db, "mr-beta-server")
    with pytest.raises(errors.CheckViolation):
        db.execute(
            "INSERT INTO llm_server (host_id, record_name, checklist) VALUES (%s, 'mr-beta-server', %s)",
            (hid, Jsonb({"bench_done": "yes"})),
        )
    db.execute(
        "INSERT INTO llm_server (host_id, record_name, checklist) VALUES (%s, 'mr-beta-server', %s)",
        (hid, Jsonb({"bench_done": True})),
    )


def test_record_name_is_unique_and_follows_the_host_rule(db):
    beta = f.host(db, "mr-beta-server")
    delta = f.host(db, "mr-delta-server")
    with pytest.raises(errors.CheckViolation):
        db.execute("INSERT INTO llm_server (host_id, record_name) VALUES (%s, 'Bad Name')", (beta,))
    db.execute(
        "INSERT INTO llm_server (host_id, record_name, sort_order) VALUES (%s, 'delta-server', 20)", (beta,)
    )
    with pytest.raises(errors.UniqueViolation):
        db.execute("INSERT INTO llm_server (host_id, record_name) VALUES (%s, 'delta-server')", (delta,))
    assert db.execute("SELECT revision, layout FROM llm_server").fetchone() == (1, [])


def test_exception_ids_and_field_keys_are_checked(db):
    with pytest.raises(errors.CheckViolation):
        db.execute("INSERT INTO lock_exception (id, fields) VALUES ('Bad Id', '{}')")
    with pytest.raises(errors.CheckViolation):
        db.execute("INSERT INTO lock_exception (id, fields) VALUES ('ok', '[]')")


@pytest.mark.parametrize("key", ["default_state", "version", "hosts", "exceptions"])
def test_registry_words_are_refused_as_extra_and_exception_keys(db, key):
    """B10:k1: the registry's own words never become a host extra key or an exception field key."""
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation), db.transaction():
        db.execute("INSERT INTO host_lock (host_id, extra) VALUES (%s, %s)", (hid, Jsonb({key: "x"})))
    with pytest.raises(errors.CheckViolation), db.transaction():
        db.execute("INSERT INTO lock_exception (id, fields) VALUES ('ok', %s)", (Jsonb({key: "x"}),))
    for host_key in ("state", "name", "unlocked_for"):
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute(
                "INSERT INTO host_lock (host_id, extra) VALUES (%s, %s)", (hid, Jsonb({host_key: "x"}))
            )
    with pytest.raises(errors.CheckViolation), db.transaction():
        db.execute("INSERT INTO lock_exception (id, fields) VALUES ('ok', %s)", (Jsonb({"id": "x"}),))


@pytest.mark.parametrize("literal", ['[0:0]={"a"}', '{{"a","b"}}', '[2:2]={"a"}'])
def test_order_arrays_must_be_one_based_and_one_dimensional(db, literal):
    """B6:c1a - the key-order arrays are rendered positionally, so their shape is checked like 0001's."""
    hid = f.host(db, "mr-alpha-server")
    db.execute("INSERT INTO lock_exception (id) VALUES ('ex')")
    statements = [
        "INSERT INTO lock_exception (id, field_order) VALUES ('ex2', %s::text[])",
        "INSERT INTO lock_exception_lane (exception_id, lane, host_id, keys) "
        f"VALUES ('ex', 'main', {hid}, %s::text[])",
        f"INSERT INTO host_lock (host_id, extra_order) VALUES ({hid}, %s::text[])",
        "INSERT INTO lock_audit (ts_text, action, source, natural_key, key_order) "
        f"VALUES ('t', 'unlock', 'import', '{NK}', %s::text[])",
    ]
    for sql in statements:
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute(sql, (literal,))


def test_backup_run_shape(db):
    db.execute(
        "INSERT INTO backup_run (started_at, file_name, status, sha256) VALUES (now(), 'msm.dump', 'ok', %s)",
        ("e" * 64,),
    )
    with pytest.raises(errors.CheckViolation):
        db.execute("INSERT INTO backup_run (started_at, status) VALUES (now(), 'maybe')")


# ---------------------------------------------------------------- settings


def test_settings_are_seeded(db):
    assert _setting(db, "lock.default_state") == "LOCKED"
    assert _setting(db, "migration.switched") is False
    assert isinstance(_setting(db, "lock.version"), int)


def test_default_state_unlocked_is_rejected(db):
    with pytest.raises(psycopg.Error) as exc:
        db.execute("UPDATE setting SET value = '\"UNLOCKED\"' WHERE key = 'lock.default_state'")
    assert exc.value.sqlstate == "23514"
    with pytest.raises(errors.CheckViolation), db.transaction():
        db.execute("SET LOCAL msm.migrating = 'on'")
        db.execute("UPDATE setting SET value = '\"UNLOCKED\"' WHERE key = 'lock.default_state'")


def test_lock_settings_are_writable_only_by_migrations(db):
    with pytest.raises(errors.CheckViolation, match="lock settings"):
        db.execute("UPDATE setting SET value = '2' WHERE key = 'lock.version'")
    with pytest.raises(errors.CheckViolation, match="lock settings"):
        db.execute("INSERT INTO setting (key, value) VALUES ('lock.extra', '1')")
    with pytest.raises(errors.CheckViolation, match="lock settings"):
        db.execute("DELETE FROM setting WHERE key = 'lock.default_state'")
    with db.transaction():
        db.execute("SET LOCAL msm.migrating = 'on'")
        db.execute("UPDATE setting SET value = '2' WHERE key = 'lock.version'")
    assert _setting(db, "lock.version") == 2


def test_migration_switched_is_one_way_without_the_guc(db):
    db.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
    with pytest.raises(errors.CheckViolation, match="unswitch"):
        db.execute("UPDATE setting SET value = 'false' WHERE key = 'migration.switched'")
    with pytest.raises(errors.CheckViolation):
        db.execute("UPDATE setting SET value = '\"no\"' WHERE key = 'migration.switched'")
    with pytest.raises(errors.CheckViolation):
        db.execute("DELETE FROM setting WHERE key = 'migration.switched'")
    with db.transaction():
        db.execute("SET LOCAL msm.allow_unswitch = 'on'")
        db.execute("UPDATE setting SET value = 'false' WHERE key = 'migration.switched'")
    assert _setting(db, "migration.switched") is False
    db.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
    # the GUC was LOCAL to that transaction: the next one is refused again
    with pytest.raises(errors.CheckViolation):
        db.execute("UPDATE setting SET value = 'false' WHERE key = 'migration.switched'")
    assert _setting(db, "migration.switched") is True


def test_other_settings_are_free_json(db):
    db.execute("INSERT INTO setting (key, value) VALUES ('ui.page_size', %s)", (json.dumps(50),))
    db.execute("UPDATE setting SET value = '60' WHERE key = 'ui.page_size'")


def test_security_definer_lock_change_is_not_public_from_its_own_migration(db):
    """B4B5:d1 - 0002 revokes PUBLIC EXECUTE itself (no window until 0004)."""
    from pathlib import Path

    text = (Path(__file__).resolve().parent.parent / "migrations" / "0002_lock_llm.sql").read_text("utf-8")
    assert "REVOKE ALL ON FUNCTION msm_lock_change" in text and "FROM PUBLIC" in text


def test_b16_d1_free_text_audit_columns_keep_line_feeds(db):
    seq = _audit(
        db, None, "mr-omega-box", task="a\nb", authorization_text="first\nsecond", previous_task="x\ny"
    )
    row = db.execute("SELECT task, authorization_text, previous_task FROM lock_audit WHERE seq = %s", (seq,))
    assert row.fetchone() == ("a\nb", "first\nsecond", "x\ny")


@pytest.mark.parametrize(
    "cols",
    [
        {"authorization_text": "a\x07b"},
        {"authorization_text": "a\rb"},
        {"action": "un\nlock"},
        {"by_user": "a\nb"},
        {"host_text": "a\nb"},
    ],
)
def test_b16_d1_identifiers_and_other_controls_stay_refused(db, cols):
    with pytest.raises(errors.CheckViolation):
        _audit(db, None, cols.pop("host_text", "mr-omega-box"), **cols)


def test_b17_j2_journal_text_cap_counts_line_feeds_like_the_validator(db):
    # B17:j2: 2000 characters INCLUDING line feeds (validate.check_journal_text counts them too)
    words = ("the host stays locked " * 100)[:999]
    at_cap = words + "\n" + words + "\n"
    assert len(at_cap) == 2000
    seq = _audit(db, None, "mr-omega-box", task=at_cap)
    assert db.execute("SELECT task FROM lock_audit WHERE seq = %s", (seq,)).fetchone()[0] == at_cap
    over = words + "s\n" + words + "\n"
    assert len(over) == 2001 and len(over.replace("\n", "")) == 1999
    with pytest.raises(errors.CheckViolation, match="lock_audit_task_check"):
        _audit(db, None, "mr-omega-box", natural_key="b" * 64 + ":1", task=over)
