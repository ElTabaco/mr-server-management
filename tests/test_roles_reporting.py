"""T08: migrations/0004_roles_reporting.sql - roles, grants, reporting views, msm_find_mentions (a6, a7)."""

import contextlib

import factories as f
import psycopg
import pytest
from psycopg import errors, sql
from psycopg.types.json import Jsonb

from msm_api import migrate

VIEWS = {
    "hosts",
    "groups",
    "lock_state",
    "lock_audit_recent",
    "services",
    "events_recent",
    "llm_servers",
    "exceptions",
    "backup_runs",
    "gaps",
    "hardware",  # 0006 (P2-D8)
    "disks",
    "storage",
    "os",  # 0007 (P2-D9)
}
ROLES = ("msm_app", "msm_grafana", "msm_backup")
PLANTED = "mr-omicron" + "-server"  # synthetic, assembled at run time


@pytest.fixture
def db(fresh_db):
    with f.migrated(fresh_db) as conn:
        yield conn


@contextlib.contextmanager
def as_role(conn, role):
    conn.execute(f"SET ROLE {role}")
    try:
        yield conn
    finally:
        conn.execute("RESET ROLE")


def _public_tables(conn):
    return sorted(r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'"))


def _sample(conn):
    gid = f.group(conn, "cluster")
    hid = f.host(conn, "mr-alpha-server", group_id=gid)
    f.alias(conn, hid, "mr-alpha")
    f.interface(conn, hid, ip="192.0.2.10", mac="00:00:5e:00:53:10", is_primary=True)
    conn.execute("INSERT INTO host_lock (host_id) VALUES (%s)", (hid,))  # state defaults to LOCKED
    return hid


# ---------------------------------------------------------------- roles


def test_roles_exist_without_elevated_attributes(db):
    rows = db.execute(
        "SELECT rolname, rolsuper, rolcreaterole, rolcreatedb, rolbypassrls FROM pg_roles"
        " WHERE rolname = ANY(%s)",
        (list(ROLES),),
    ).fetchall()
    assert sorted(r[0] for r in rows) == sorted(ROLES)
    assert all(r[1:] == (False, False, False, False) for r in rows)


def test_grafana_role_settings_are_read_only_with_a_timeout(db):
    settings = db.execute(
        "SELECT unnest(setconfig) FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole"
        " WHERE r.rolname = 'msm_grafana' AND s.setdatabase = 0"
    ).fetchall()
    flat = {r[0] for r in settings}
    assert "default_transaction_read_only=on" in flat
    assert "statement_timeout=5s" in flat


def test_migration_reapplies_cleanly_in_a_second_database(db, pg_server):
    other = pg_server.create_db()
    try:
        with f.migrated(other) as conn:
            assert conn.execute("SELECT count(*) FROM schema_migrations").fetchone()[0] >= 4
    finally:
        pg_server.drop_db(other)


# ---------------------------------------------------------------- grafana


def test_grafana_reads_every_reporting_view(db):
    _sample(db)
    views = {r[0] for r in db.execute("SELECT viewname FROM pg_views WHERE schemaname = 'reporting'")}
    assert views == VIEWS
    with as_role(db, "msm_grafana"):
        for view in sorted(VIEWS):
            db.execute(f"SELECT * FROM reporting.{view}").fetchall()


def test_grafana_cannot_read_base_tables_call_mentions_or_write(db):
    _sample(db)
    with as_role(db, "msm_grafana"):
        for table in _public_tables(db):
            with pytest.raises(errors.InsufficientPrivilege):
                db.execute(f"SELECT 1 FROM public.{table} LIMIT 1")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("SELECT * FROM msm_find_mentions('mr-alpha')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("INSERT INTO host_group (name) VALUES ('x')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("CREATE TABLE reporting.x (id int)")


# ---------------------------------------------------------------- app


def test_app_has_dml_through_the_factories_and_triggers(db):
    with as_role(db, "msm_app"):
        hid = _sample(db)
        f.hardware(db, hid, cpu="example-cpu-1")
        f.ssh_option(db, hid, "User", "svcuser")
        f.service(db, "example-api", namespace="example", port=8080)
        db.execute("UPDATE host SET role = 'node' WHERE id = %s", (hid,))
        db.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
        db.execute("DELETE FROM host WHERE id = %s", (hid,))
        assert db.execute("SELECT * FROM msm_find_mentions('mr-alpha-server')").fetchall() == []


def test_app_cannot_create_tables_or_touch_migration_state(db):
    with as_role(db, "msm_app"):
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("CREATE TABLE public.x (id int)")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("DELETE FROM schema_migrations")


def test_app_cannot_unswitch_with_the_guc_and_only_through_msm_unswitch(db):
    """B7:a4 - msm_app can set any custom GUC, so the GUC alone must not allow true -> false."""
    db.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
    with as_role(db, "msm_app"):
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute("SET LOCAL msm.allow_unswitch = 'on'")
            db.execute("UPDATE setting SET value = 'false' WHERE key = 'migration.switched'")
        with pytest.raises(errors.ObjectNotInPrerequisiteState), db.transaction():
            db.execute("SELECT msm_import_reset()")
        with pytest.raises(errors.InvalidParameterValue), db.transaction():
            db.execute("SELECT msm_unswitch('  ')")
        assert db.execute("SELECT msm_unswitch('owner: retry G12 (example)')").fetchone()[0] is True
        assert db.execute("SELECT msm_unswitch('again')").fetchone()[0] is False
        assert db.execute("SELECT current_setting('msm.allow_unswitch', true)").fetchone()[0] in ("", None)
    assert db.execute("SELECT value FROM setting WHERE key = 'migration.switched'").fetchone()[0] is False
    rows = db.execute("SELECT host_id, kind, action, detail FROM event").fetchall()
    assert rows == [(None, "migration", "unswitch", {"authorization": "owner: retry G12 (example)"})]


def test_app_cannot_forge_change_or_delete_migration_events(db):
    """B8:u1 - the unswitch / import-reset records are written by the SECURITY DEFINER functions only."""
    db.execute("UPDATE setting SET value = 'true' WHERE key = 'migration.switched'")
    with as_role(db, "msm_app"):
        assert db.execute("SELECT msm_unswitch('owner: example')").fetchone()[0] is True
        eid = db.execute("SELECT id FROM event WHERE kind = 'migration'").fetchone()[0]
        for stmt in (
            "INSERT INTO event (kind, action) VALUES ('migration', 'unswitch')",
            f"UPDATE event SET detail = '{{}}' WHERE id = {eid}",
            f"UPDATE event SET kind = 'note' WHERE id = {eid}",
            f"DELETE FROM event WHERE id = {eid}",
        ):
            with pytest.raises(errors.CheckViolation), db.transaction():
                db.execute(stmt)
        nid = db.execute("INSERT INTO event (kind) VALUES ('note') RETURNING id").fetchone()[0]
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute(f"UPDATE event SET kind = 'migration' WHERE id = {nid}")
        db.execute("SELECT msm_import_reset()")
    rows = db.execute("SELECT action, detail FROM event WHERE kind = 'migration' ORDER BY id").fetchall()
    assert rows == [("unswitch", {"authorization": "owner: example"}), ("import-reset", {})]


def test_app_reads_the_gaps_view_for_metrics_but_no_other_reporting_view(db):
    """B7:m1 - msm_gaps_total is computed by the API (msm_app) from reporting.gaps."""
    with as_role(db, "msm_app"):
        assert db.execute("SELECT count(*) FROM reporting.gaps").fetchone()[0] == 0
        with pytest.raises(errors.InsufficientPrivilege), db.transaction():
            db.execute("SELECT count(*) FROM reporting.hosts")


def test_app_cannot_write_lock_settings_even_with_the_migration_guc(db):
    with as_role(db, "msm_app"), pytest.raises(errors.CheckViolation), db.transaction():
        db.execute("SET LOCAL msm.migrating = 'on'")
        db.execute("UPDATE setting SET value = '2' WHERE key = 'lock.version'")


# ---------------------------------------------------------------- backup


def test_backup_reads_every_table_and_inserts_only_backup_runs(db):
    hid = _sample(db)
    with as_role(db, "msm_backup"):
        for table in _public_tables(db):
            db.execute(f"SELECT * FROM public.{table}").fetchall()
        db.execute("INSERT INTO backup_run (started_at, status, file_name) VALUES (now(), 'ok', 'msm.dump')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("UPDATE host SET role = 'x' WHERE id = %s", (hid,))
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("INSERT INTO host_group (name) VALUES ('x')")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("DELETE FROM backup_run")


# ---------------------------------------------------------------- privileges by default (a7)


def test_functions_are_not_executable_by_public_now_or_by_default(db):
    public_exec = db.execute(
        "SELECT count(*) FROM pg_proc p JOIN pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname = 'public' AND has_function_privilege('msm_grafana', p.oid, 'EXECUTE')"
    ).fetchone()[0]
    assert public_exec == 0
    db.execute("CREATE FUNCTION public.later_fn() RETURNS int LANGUAGE sql RETURN 1")
    db.execute("CREATE TABLE public.later_table (id int)")
    assert db.execute(
        "SELECT has_function_privilege('msm_grafana', 'public.later_fn()', 'EXECUTE')"
    ).fetchone() == (False,)
    assert db.execute(
        "SELECT has_function_privilege('msm_app', 'public.later_fn()', 'EXECUTE')"
    ).fetchone() == (True,)
    assert db.execute("SELECT has_table_privilege('msm_app', 'public.later_table', 'INSERT')").fetchone() == (
        True,
    )
    assert db.execute(
        "SELECT has_table_privilege('msm_grafana', 'public.later_table', 'SELECT')"
    ).fetchone() == (False,)


# ---------------------------------------------------------------- mentions + gaps


def test_find_mentions_finds_a_planted_name_everywhere_it_hides(db):
    hid = _sample(db)
    f.event(db, hid, kind="rename", detail={"old": PLANTED, "new": "mr-alpha-server"})
    db.execute(
        "INSERT INTO lock_exception (id, fields) VALUES ('example-review', %s)",
        (Jsonb({"preferred_for_review": PLANTED, "purpose": "x"}),),
    )
    db.execute(
        "UPDATE host_group SET vault_intro = %s WHERE name = 'cluster'", ([f"Runs next to {PLANTED}."],)
    )
    db.execute(
        "INSERT INTO lock_audit (ts_text, action, host_text, source, natural_key)"
        " VALUES ('t', 'unlock', %s, 'import', %s)",
        (PLANTED, "e" * 64 + ":1"),
    )
    found = {
        (r[0], r[2], r[3])
        for r in db.execute("SELECT tbl, row_ref, field, kind FROM msm_find_mentions(%s)", (PLANTED,))
    }
    assert ("event", "detail", "history") in found
    assert ("lock_exception", "fields", "structured") in found
    assert ("host_group", "vault_intro", "free_text") in found
    assert ("lock_audit", "host_text", "history") in found


def test_find_mentions_matches_whole_names_and_ips_only(db):
    _sample(db)
    by_term = lambda t: {(r[0], r[2]) for r in db.execute("SELECT * FROM msm_find_mentions(%s)", (t,))}  # noqa: E731
    assert ("host", "name") in by_term("mr-alpha-server")
    assert ("host", "name") in by_term("MR-ALPHA-SERVER")
    assert ("host_alias", "alias") in by_term("mr-alpha")
    assert ("host", "name") not in by_term("mr-alpha")
    assert ("network_interface", "ip") in by_term("192.0.2.10")
    assert by_term("192.0.2.1") == set()
    assert by_term("alpha") == set()
    with pytest.raises(errors.InvalidParameterValue):
        db.execute("SELECT * FROM msm_find_mentions('  ')")


def test_gaps_list_missing_required_facts(db):
    hid = _sample(db)
    gaps = {r[0] for r in db.execute("SELECT fact FROM reporting.gaps WHERE host = 'mr-alpha-server'")}
    assert {"hardware.cpu", "os.kernel", "storage>=1"} <= gaps
    assert "interface.mac" not in gaps
    f.hardware(db, hid, cpu="example-cpu-1")
    f.storage(db, hid, mount="/srv")
    gaps = {r[0] for r in db.execute("SELECT fact FROM reporting.gaps WHERE host = 'mr-alpha-server'")}
    assert "hardware.cpu" not in gaps and "storage>=1" not in gaps and "os.kernel" in gaps


# ---------------------------------------------------------------- B3:r1 mentions cover every text place

# Columns msm_find_mentions never scans (kept identical to EXCLUDED in 0004): checksums, natural keys and
# closed enumerations - none of them can hold a host name.
EXCLUDED = {
    "schema_migrations.version",
    "schema_migrations.checksum",
    "lock_audit.natural_key",
    "backup_run.sha256",
    "backup_run.status",
    "access_method.protocol",
    "artifact_entry.artifact",
    "artifact_text.artifact",
    "artifact_text.slot",
    "entity_type.applies_to",
    "entity_type.required_facts",
    "host_lock.state",
    "lock_audit.source",
    "ssh_host_option.keyword",
}
# Scanned, but a dashed host name cannot be stored there (their own CHECK rule); the test proves the CHECK.
UNPLANTABLE = {
    "setting.key",
    "lock_exception_lane.lane",
    "access_method.credential_ref",
    "access_method.sudo_secret_ref",
    "disk.kind",  # 0006: a closed enumeration (ssd, hdd, ...)
}
FACT_TABLES = set(f.NON_FACT)
SCANNED_TYPES = ("text", "character varying", "jsonb", "json", "inet", "cidr")


def _text_columns(conn):
    rows = conn.execute(
        "SELECT table_name, column_name, data_type, udt_name FROM information_schema.columns c"
        " JOIN information_schema.tables t USING (table_schema, table_name)"
        " WHERE c.table_schema = 'public' AND t.table_type = 'BASE TABLE'"
        "   AND (data_type = ANY(%s)"
        "        OR (data_type = 'ARRAY' AND udt_name IN ('_text', '_varchar', '_inet')))",
        (list(SCANNED_TYPES),),
    ).fetchall()
    return {f"{t}.{c}": (dt, udt) for t, c, dt, udt in rows}


def _seed_every_table(conn):
    gid = f.group(conn, "cluster")
    other = f.host(conn, "mr-beta-server", group_id=gid, role="node")
    f.alias(conn, other, "mr-beta")
    f.interface(conn, other, ip="192.0.2.20", mac="00:00:5e:00:53:20", is_primary=True)
    f.access(conn, other, protocol="ssh", sudo_secret_ref="MR_BETA_SUDO_PASSWORD")
    f.ssh_option(conn, other, "HostName", "192.0.2.20")
    f.artifact_entry(conn, other, "ssh_config", ["mr-beta-server"], comment_before=["# beta"])
    conn.execute(
        "INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'header', %s)", (["# h"],)
    )
    conn.execute("INSERT INTO vault_row (host_id, cells) VALUES (%s, %s)", (other, Jsonb({"Access": "ssh"})))
    conn.execute(
        "INSERT INTO doc_link (host_id, kind, target, title) VALUES (%s, 'vault', 'Projects/x.md', 't')",
        (other,),
    )
    f.hardware(conn, other, cpu="example-cpu-1")
    f.os_info(conn, other, kernel="6.1.0")
    f.storage(conn, other, mount="/srv", purpose="data")
    f.disk(conn, other, name="sda", model="example-disk", transport="sata")
    f.service(
        conn, "example-api", host_id=other, endpoint_url="http://192.0.2.20:8080/", lb_ip="198.51.100.20"
    )
    f.event(conn, other, kind="note", task="example-task")
    conn.execute("INSERT INTO host_lock (host_id) VALUES (%s)", (other,))
    conn.execute(
        "INSERT INTO lock_exception (id, fields, field_order) VALUES ('example-review', %s, %s)",
        (Jsonb({"purpose": "x"}), ["purpose"]),
    )
    conn.execute(
        "INSERT INTO lock_exception_lane (exception_id, lane, host_id, keys)"
        " VALUES ('example-review', 'main', %s, %s)",
        (other, ["purpose"]),
    )
    conn.execute(
        "INSERT INTO lock_audit (ts_text, action, host_id, host_text, source, natural_key)"
        " VALUES ('t', 'add', %s, 'mr-beta-server', 'import', %s)",
        (other, "b" * 64 + ":1"),
    )
    conn.execute(
        "INSERT INTO llm_server (host_id, record_name, model) VALUES (%s, 'mr-beta-server', 'm')", (other,)
    )
    conn.execute("INSERT INTO backup_run (started_at, status, file_name) VALUES (now(), 'ok', 'msm.dump')")
    conn.execute("INSERT INTO setting (key, value) VALUES ('ui.note', '\"x\"')")
    return other


def _candidates(name, dt, udt):
    if dt in ("inet", "cidr") or udt == "_inet":
        return []
    if dt == "ARRAY":
        return [[f"see {name}.local here"], [name], [f"# see {name}.local here"]]
    if dt in ("jsonb", "json"):
        return [{"note": f"{name}.lan"}, [name], {name: True}]
    return [f"http://{name}.lan:8080/", name]


def _plant(conn, tbl, col, value, dt="text"):
    """UPDATE one existing row of TBL so COL holds VALUE (restamps sources on fact tables)."""
    where = {"setting": "WHERE key = 'ui.note'", "entity_type": "WHERE name = 'device'"}.get(tbl, "")
    target = sql.SQL("ctid = (SELECT ctid FROM {} {} LIMIT 1)").format(sql.Identifier(tbl), sql.SQL(where))
    sets = [sql.SQL("{} = %s").format(sql.Identifier(col))]
    params = [Jsonb(value) if dt in ("jsonb", "json") else value]
    if tbl in FACT_TABLES and col != "sources" and col not in f.NON_FACT[tbl]:
        sets.append(sql.SQL("sources = sources || %s"))
        params.append(
            Jsonb({("attributes.note" if col == "attributes" else col): f.source(ref="test:plant")})
        )
    conn.execute(
        sql.SQL("UPDATE {} SET {} WHERE {}").format(sql.Identifier(tbl), sql.SQL(", ").join(sets), target),
        params,
    )


def _plant_through_cascading_parent(conn, tbl, col, value):
    """A foreign-key column with ON UPDATE CASCADE gets VALUE by renaming the parent row it points to."""
    fk = conn.execute(
        "SELECT pc.relname, pa.attname FROM pg_constraint con"
        " JOIN pg_class c ON c.oid = con.conrelid"
        " JOIN pg_attribute a ON a.attrelid = c.oid AND a.attnum = con.conkey[1]"
        " JOIN pg_class pc ON pc.oid = con.confrelid"
        " JOIN pg_attribute pa ON pa.attrelid = pc.oid AND pa.attnum = con.confkey[1]"
        " WHERE con.contype = 'f' AND con.confupdtype = 'c' AND c.relname = %s AND a.attname = %s",
        (tbl, col),
    ).fetchone()
    if fk is None:
        return False
    parent, pcol = fk
    conn.execute(
        sql.SQL("UPDATE {} SET {} = %s WHERE {} = (SELECT {} FROM {} LIMIT 1)").format(
            sql.Identifier(parent),
            sql.Identifier(pcol),
            sql.Identifier(pcol),
            sql.Identifier(col),
            sql.Identifier(tbl),
        ),
        (value,),
    )
    return True


def _found(conn, term):
    return {(r[0], r[2]) for r in conn.execute("SELECT * FROM msm_find_mentions(%s)", (term,))}


def test_mention_columns_are_every_text_column_except_the_explicit_exclusions(db):
    cols = set(_text_columns(db))
    scanned = {f"{r[0]}.{r[1]}" for r in db.execute("SELECT tbl, col FROM msm_mention_columns()")}
    assert cols >= EXCLUDED, "stale exclusion"
    assert scanned == cols - EXCLUDED


def test_find_mentions_reports_a_name_planted_in_every_scanned_column(db):
    _seed_every_table(db)
    name = PLANTED
    ip = "198.51.100." + "77"
    cols = _text_columns(db)
    missed, unplanted = [], []
    for key in sorted(set(cols) - EXCLUDED):
        tbl, col = key.split(".")
        dt, udt = cols[key]
        with db.transaction(force_rollback=True):
            term = name
            if dt in ("inet", "cidr") or udt == "_inet":
                term = ip
                _plant(db, tbl, col, [ip] if dt == "ARRAY" else ip, dt)
            elif col == "sources":
                db.execute(
                    sql.SQL(
                        "UPDATE {} SET sources = coalesce((SELECT jsonb_object_agg(k, v || %s)"
                        " FROM jsonb_each(sources) e(k, v)), %s) WHERE ctid = (SELECT ctid FROM {} LIMIT 1)"
                    ).format(sql.Identifier(tbl), sql.Identifier(tbl)),
                    (Jsonb({"ref": f"notes:{name}.md"}), Jsonb({"role": f.source(ref=f"notes:{name}.md")})),
                )
            elif tbl == "host_lock" and col.startswith("unlocked_"):
                hid = db.execute("SELECT host_id FROM host_lock LIMIT 1").fetchone()[0]
                vals = {"unlocked_for": "t", "unlocked_by_text": "o", "unlocked_at_text": "2026"} | {
                    col: name
                }
                db.execute(
                    "SELECT * FROM msm_lock_change(%s, 'UNLOCKED', %s, %s, %s, %s)",
                    (
                        hid,
                        vals["unlocked_for"],
                        vals["unlocked_by_text"],
                        vals["unlocked_at_text"],
                        Jsonb(
                            {
                                "ts_text": "t",
                                "action": "unlock",
                                "source": "api",
                                "natural_key": "c" * 64 + ":1",
                            }
                        ),
                    ),
                )
            else:
                ok = False
                for value in _candidates(name, dt, udt):
                    try:
                        with db.transaction():
                            _plant(db, tbl, col, value, dt)
                        ok = True
                        break
                    except (
                        errors.CheckViolation,
                        errors.DatatypeMismatch,
                        errors.InvalidTextRepresentation,
                        errors.UniqueViolation,
                        errors.ForeignKeyViolation,
                    ):
                        continue
                if not ok:
                    ok = _plant_through_cascading_parent(db, tbl, col, name)
                if not ok:
                    unplanted.append(key)
                    continue
            if (tbl, col) not in _found(db, term):
                missed.append(key)
    assert missed == []
    assert sorted(unplanted) == sorted(UNPLANTABLE), unplanted


@pytest.mark.parametrize(
    "text",
    [
        "http://{n}.lan:8080/",
        "see {n}.local.",
        "HostName {n}.example.org",
        "user@{n}",
        "{n}:22",
        "({n})",
        "{n}.",
        '"{n}"',
        "nas.{n}.lan",
        "a.{n}",
    ],
)
def test_find_mentions_matches_fqdn_and_url_forms(db, text):
    gid = f.group(db, "cluster")
    db.execute("UPDATE host_group SET description = %s WHERE id = %s", (text.format(n=PLANTED), gid))
    assert ("host_group", "description") in _found(db, PLANTED)


@pytest.mark.parametrize("text", ["{n}-2", "x{n}", "{n}_x", "a-{n}", "a_{n}"])
def test_find_mentions_does_not_match_inside_longer_names(db, text):
    gid = f.group(db, "cluster")
    db.execute("UPDATE host_group SET description = %s WHERE id = %s", (text.format(n=PLANTED), gid))
    assert ("host_group", "description") not in _found(db, PLANTED)


def test_find_mentions_keeps_the_ip_rule_strict(db):
    gid = f.group(db, "cluster")
    db.execute(
        "UPDATE host_group SET description = 'at 192.0.2.10:8080 and 192.0.2.1.' WHERE id = %s", (gid,)
    )
    assert ("host_group", "description") in _found(db, "192.0.2.10")
    assert ("host_group", "description") in _found(db, "192.0.2.1")
    db.execute("UPDATE host_group SET description = 'at 192.0.2.10 only' WHERE id = %s", (gid,))
    assert ("host_group", "description") not in _found(db, "192.0.2.1")


def test_find_mentions_returns_the_owning_host_id(db):
    hid = _sample(db)
    rows = db.execute("SELECT tbl, owner_host_id FROM msm_find_mentions('mr-alpha')").fetchall()
    assert ("host_alias", hid) in rows


# ---------------------------------------------------------------- B3:r3 lock state only via msm_lock_change


def _audit_line(nk="d", **extra):
    return Jsonb(
        {
            "ts_text": "2026-01-01T00:00:00Z",
            "action": "unlock",
            "source": "api",
            "natural_key": nk * 64 + ":1",
        }
        | extra
    )


def test_app_cannot_change_lock_state_directly(db):
    hid = _sample(db)
    with as_role(db, "msm_app"):
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute(
                "UPDATE host_lock SET state = 'UNLOCKED', unlocked_for = 't', unlocked_by_text = 'o',"
                " unlocked_at_text = 'x' WHERE host_id = %s",
                (hid,),
            )
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("UPDATE host_lock SET lock_seq = 99 WHERE host_id = %s", (hid,))
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("DELETE FROM host_lock WHERE host_id = %s", (hid,))
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("INSERT INTO host_lock (host_id, state) VALUES (%s, 'UNLOCKED')", (hid,))
        db.execute(
            "UPDATE host_lock SET extra = '{\"note\": \"x\"}', extra_order = '{note}' WHERE host_id = %s",
            (hid,),
        )
    assert db.execute("SELECT state, lock_seq FROM host_lock WHERE host_id = %s", (hid,)).fetchone() == (
        "LOCKED",
        0,
    )


def test_lock_change_function_writes_the_audit_row_and_the_new_seq(db):
    hid = _sample(db)
    with as_role(db, "msm_app"):
        state, seq = db.execute(
            "SELECT * FROM msm_lock_change(%s, 'UNLOCKED', 'example-task', 'owner', '2026-01-01', %s)",
            (hid, _audit_line(task="example-task", host_text="mr-alpha-server")),
        ).fetchone()
        assert state == "UNLOCKED"
        row = db.execute(
            "SELECT host_id, action, task, source FROM lock_audit WHERE seq = %s", (seq,)
        ).fetchone()
        assert row == (hid, "unlock", "example-task", "api")
        state2, seq2 = db.execute(
            "SELECT * FROM msm_lock_change(%s, 'LOCKED', NULL, NULL, NULL, %s)",
            (hid, _audit_line("e", action="relock")),
        ).fetchone()
    assert state2 == "LOCKED" and seq2 > seq
    assert db.execute("SELECT state, lock_seq FROM host_lock WHERE host_id = %s", (hid,)).fetchone() == (
        "LOCKED",
        seq2,
    )


def test_lock_change_function_refuses_bad_audit_input(db):
    hid = _sample(db)
    with as_role(db, "msm_app"):
        for bad in (_audit_line(seq=5), _audit_line(host_id=1), _audit_line(nope=1), Jsonb([1])):
            with pytest.raises(psycopg.Error), db.transaction():
                db.execute("SELECT * FROM msm_lock_change(%s, 'LOCKED', NULL, NULL, NULL, %s)", (hid, bad))
        with pytest.raises(psycopg.Error, match="host-not-found"), db.transaction():
            db.execute(
                "SELECT * FROM msm_lock_change(%s, 'LOCKED', NULL, NULL, NULL, %s)",
                (hid + 999, _audit_line()),
            )
    assert db.execute("SELECT count(*) FROM lock_audit").fetchone() == (0,)


def test_lock_state_change_without_an_audit_row_is_refused_even_for_the_owner(db):
    hid = _sample(db)
    with pytest.raises(errors.CheckViolation, match="audit"):
        db.execute(
            "UPDATE host_lock SET state = 'UNLOCKED', unlocked_for = 't', unlocked_by_text = 'o',"
            " unlocked_at_text = 'x', lock_seq = lock_seq + 1 WHERE host_id = %s",
            (hid,),
        )
    with pytest.raises(errors.CheckViolation, match="lock_seq"):
        db.execute("UPDATE host_lock SET lock_seq = -1 + lock_seq WHERE host_id = %s", (hid,))


# ---------------------------------------------------------------- B3:r4 least privilege


def test_app_cannot_reset_sequences_edit_audit_or_forge_backups(db):
    hid = _sample(db)
    db.execute(
        "INSERT INTO lock_audit (ts_text, action, host_id, host_text, source, natural_key)"
        " VALUES ('t', 'add', %s, 'mr-alpha-server', 'import', %s)",
        (hid, "f" * 64 + ":1"),
    )
    db.execute("INSERT INTO backup_run (started_at, status) VALUES (now(), 'ok')")
    with as_role(db, "msm_app"):
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("SELECT setval('lock_audit_seq_seq', 1)")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("UPDATE lock_audit SET task = 'x'")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("DELETE FROM lock_audit")
        for stmt in (
            "INSERT INTO backup_run (started_at, status) VALUES (now(), 'ok')",
            "UPDATE backup_run SET status = 'failed'",
            "DELETE FROM backup_run",
        ):
            with pytest.raises(errors.InsufficientPrivilege):
                db.execute(stmt)
        assert db.execute("SELECT count(*) FROM backup_run").fetchone() == (1,)
        db.execute(
            "INSERT INTO lock_audit (ts_text, action, host_text, source, natural_key)"
            " VALUES ('t', 'add', 'x', 'local', %s)",
            ("0" * 64 + ":1",),
        )


@pytest.mark.parametrize("role", ["msm_app", "msm_grafana"])
def test_roles_cannot_create_temp_tables(db, role):
    with as_role(db, role):
        db.execute("SET default_transaction_read_only = off")
        with pytest.raises(errors.InsufficientPrivilege):
            db.execute("CREATE TEMP TABLE t_probe (id int)")
        db.execute("RESET default_transaction_read_only")


def test_audit_purge_deletes_only_journal_rows_of_the_force_deleted_host(db):
    """B10-D1/B10:s2: no word-based purge; msm_force_delete_host purges the deleted host's rows only."""
    hid = _sample(db)
    gone = f.host(db, "mr-delta-server")
    for i, (h, text) in enumerate(
        [
            (hid, "mr-alpha-server"),
            (gone, "mr-delta-server"),
            (None, "mr-gamma-server"),
            (None, "mr-delta-server"),
        ]
    ):
        db.execute(
            "INSERT INTO lock_audit (ts_text, action, host_id, host_text, source, natural_key)"
            " VALUES ('t', 'add', %s, %s, 'import', %s)",
            (h, text, str(i) * 64 + ":1"),
        )
    with as_role(db, "msm_app"):
        assert db.execute("SELECT to_regprocedure('msm_purge_audit_mentions(text[])')").fetchone() == (None,)
        rows = db.execute("SELECT outcome FROM msm_force_delete_host(%s)", (gone,)).fetchall()
        assert rows.count(("purged",)) == 2
    left = sorted(r[0] for r in db.execute("SELECT host_text FROM lock_audit"))
    assert left == ["mr-alpha-server", "mr-gamma-server"]


# ---------------------------------------------------------------- B3:r5 role attributes reset on every run


def test_every_migration_run_resets_elevated_role_attributes(db):
    db.execute("ALTER ROLE msm_app SUPERUSER CREATEDB CREATEROLE REPLICATION BYPASSRLS")
    db.execute("GRANT pg_write_all_data TO msm_grafana")
    try:
        assert migrate.apply(db, f.MIGRATIONS) == []
        rows = db.execute(
            "SELECT rolname, rolsuper, rolcreatedb, rolcreaterole, rolreplication, rolbypassrls, rolcanlogin"
            " FROM pg_roles WHERE rolname = ANY(%s)",
            (list(ROLES),),
        ).fetchall()
        assert all(r[1:6] == (False,) * 5 and r[6] is True for r in rows), rows
        members = db.execute(
            "SELECT r.rolname, g.rolname FROM pg_auth_members m JOIN pg_roles r ON r.oid = m.member"
            " JOIN pg_roles g ON g.oid = m.roleid WHERE r.rolname = ANY(%s)",
            (list(ROLES),),
        ).fetchall()
        assert sorted(members) == [("msm_backup", "pg_read_all_data")]
    finally:
        db.execute("ALTER ROLE msm_app NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS")
        db.execute("REVOKE pg_write_all_data FROM msm_grafana")


# ------------------------------ B4B5:r1 names inside JSON strings after escapes


@pytest.mark.parametrize("sep", ["\n", "\t", "\r", "\u00e9", "\\", '"', "\u2003"])
@pytest.mark.parametrize(
    "target", ["event.detail", "lock_audit.details", "llm_server.layout", "host.attributes"]
)
def test_find_mentions_finds_a_name_after_an_escaped_character_in_json(db, target, sep):
    hid = _sample(db)
    text = f"line1{sep}{PLANTED} rest"
    if target == "event.detail":
        f.event(db, hid, detail={"note": text})
    elif target == "lock_audit.details":
        db.execute(
            "INSERT INTO lock_audit (ts_text, action, host_text, source, natural_key, details)"
            " VALUES ('t', 'note', 'x', 'api', %s, %s)",
            ("e" * 64 + ":1", Jsonb({"k": [1, {"deep": text}]})),
        )
    elif target == "llm_server.layout":
        db.execute(
            "INSERT INTO llm_server (host_id, record_name, layout) VALUES (%s, 'rec-x', %s)",
            (hid, Jsonb([["notes", text]])),
        )
    else:
        db.execute(
            "UPDATE host SET attributes = %s, sources = sources || %s WHERE id = %s",
            (Jsonb({"note": text}), Jsonb({"attributes.note": f.source(ref="test:plant")}), hid),
        )
    tbl, col = target.split(".")
    assert (tbl, col) in _found(db, PLANTED)


def test_find_mentions_finds_a_name_used_as_a_json_key(db):
    hid = _sample(db)
    f.event(db, hid, detail={f"x\n{PLANTED}": 1})
    assert ("event", "detail") in _found(db, PLANTED)


def test_dynamic_sql_functions_run_without_jit(db):
    """T56 CI round 2: the CI/cluster image ships LLVM JIT; 24 of the 114 per-column queries of
    msm_find_mentions plan above jit_above_cost (20 above the inline/optimize thresholds), so every mentions /
    force-delete call compiled code for seconds and the CLI's 5 s request timeout fired. Functions that run
    dynamic SQL over the mention columns pin jit=off (a function setting is part of the definition, so a
    restore keeps it)."""
    rows = db.execute(
        "SELECT p.proname, coalesce(p.proconfig, '{}') FROM pg_proc p"
        " JOIN pg_namespace n ON n.oid = p.pronamespace"
        " WHERE n.nspname = 'public' AND p.prosrc ILIKE '%EXECUTE format(%'"
    ).fetchall()
    names = {r[0] for r in rows}
    assert {"msm_find_mentions", "msm_force_delete_host"} <= names
    assert {name: cfg for name, cfg in rows if "jit=off" not in cfg} == {}


def test_app_and_grafana_logins_run_without_jit(db):
    """Same cause for the API's and Grafana's own queries (Grafana has a 5 s statement_timeout)."""
    for role in ("msm_app", "msm_grafana"):
        flat = {
            r[0]
            for r in db.execute(
                "SELECT unnest(setconfig) FROM pg_db_role_setting s JOIN pg_roles r ON r.oid = s.setrole"
                " WHERE r.rolname = %s AND s.setdatabase = 0",
                (role,),
            ).fetchall()
        }
        assert "jit=off" in flat, role
