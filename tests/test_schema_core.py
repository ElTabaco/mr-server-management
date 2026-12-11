"""T05: migrations/0001_core.sql - core tables, CHECKs mirroring validate.py, triggers, provenance."""

import json
from pathlib import Path

import factories as f
import psycopg
import pytest
from psycopg import errors

from msm_inventory import validate

CORPUS = json.loads((Path(__file__).resolve().parent / "data" / "malicious_corpus.json").read_text("utf-8"))


@pytest.fixture
def db(fresh_db):
    with f.migrated(fresh_db) as conn:
        yield conn


@pytest.fixture(scope="module")
def rules_db(pg_server):
    """One migrated database for the read-only rule-function checks (hundreds of corpus entries)."""
    dsn = pg_server.create_db()
    try:
        with f.migrated(dsn) as conn:
            yield conn
    finally:
        pg_server.drop_db(dsn)


def _count(conn, table, where="true", params=()):
    return conn.execute(f"SELECT count(*) FROM {table} WHERE {where}", params).fetchone()[0]  # noqa: S608


# ---------------------------------------------------------------- structure


def test_core_tables_exist_without_lock_llm_or_backup_tables(db):
    tables = {r[0] for r in db.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
    assert tables >= f.CORE_TABLES
    assert not {"host_lock", "lock_exception", "lock_audit", "llm_server", "backup_run"} & (
        tables - f.LATER_TABLES
    )


def test_entity_types_are_seeded_with_required_facts(db):
    rows = dict(db.execute("SELECT name, required_facts FROM entity_type"))
    assert {"server", "nas", "device", "adb-device"} <= set(rows)
    assert "hardware.cpu" in rows["server"] and "storage>=1" in rows["server"]
    with pytest.raises(errors.CheckViolation):
        db.execute(
            "INSERT INTO entity_type (name, applies_to, required_facts) VALUES ('x', 'host', '{bogus}')"
        )


def test_every_service_kind_of_the_import_snapshot_is_a_seeded_entity_type(db):
    """T24B-FFIX-2: service.kind is an FK to entity_type; the builder emits kind llm-endpoint."""
    expected = json.loads(
        (Path(__file__).resolve().parent / "fixtures" / "synthetic" / "expected_snapshot.json").read_text(
            "utf-8"
        )
    )
    kinds = {s["kind"] for s in expected["services"]}
    assert "llm-endpoint" in kinds
    seeded = dict(db.execute("SELECT name, applies_to FROM entity_type"))
    assert all(seeded.get(k) == "service" for k in kinds), kinds - set(seeded)


def test_updated_at_is_touched_on_update(db):
    hid = f.host(db, "mr-alpha-server")
    before = db.execute("SELECT updated_at FROM host WHERE id = %s", (hid,)).fetchone()[0]
    with db.transaction():
        db.execute("UPDATE host SET role = 'node' WHERE id = %s", (hid,))
    assert db.execute("SELECT updated_at FROM host WHERE id = %s", (hid,)).fetchone()[0] > before


# ---------------------------------------------------------------- names, aliases, groups


def test_host_delete_cascades_to_its_rows(db):
    hid = f.host(db, "mr-alpha-server")
    f.alias(db, hid, "mr-alpha")
    f.interface(db, hid, ip="192.0.2.10", mac="00:00:5e:00:53:10", is_primary=True)
    f.hardware(db, hid, cpu="example-cpu-1")
    f.os_info(db, hid, kernel="6.1.0")
    f.storage(db, hid, mount="/srv", fs="ext4")
    f.disk(db, hid, name="sda", size_bytes=500_107_862_016, kind="ssd")
    f.access(db, hid, protocol="ssh", sudo_secret_ref="MR_ALPHA_SUDO_PASSWORD")
    f.ssh_option(db, hid, "User", "svcuser")
    f.artifact_entry(db, hid, "ssh_config", names=["mr-alpha-server", "mr-alpha", "192.0.2.10"])
    db.execute("INSERT INTO vault_row (host_id, cells, sort_order) VALUES (%s, '{}', 10)", (hid,))
    f.event(db, hid, kind="note", detail={"text": "x"})
    db.execute("DELETE FROM host WHERE id = %s", (hid,))
    for table in f.HOST_CHILD_TABLES:
        assert _count(db, table, "host_id = %s", (hid,)) == 0, table


def test_group_delete_is_restricted_while_hosts_use_it(db):
    gid = f.group(db, "cluster")
    f.host(db, "mr-alpha-server", group_id=gid)
    with pytest.raises(errors.RestrictViolation):
        db.execute("DELETE FROM host_group WHERE id = %s", (gid,))
    empty = f.group(db, "spare")
    db.execute("DELETE FROM host_group WHERE id = %s", (empty,))


def test_alias_may_not_equal_a_host_name_and_vice_versa(db):
    alpha = f.host(db, "mr-alpha-server")
    beta = f.host(db, "mr-beta-server")
    with pytest.raises(errors.UniqueViolation):
        f.alias(db, alpha, "mr-beta-server")
    f.alias(db, alpha, "mr-alpha")
    with pytest.raises(errors.UniqueViolation):
        f.alias(db, beta, "mr-alpha")  # alias UQ
    with pytest.raises(errors.UniqueViolation):
        f.host(db, "mr-alpha")
    with pytest.raises(errors.UniqueViolation):
        db.execute("UPDATE host SET name = 'mr-alpha' WHERE id = %s", (beta,))


@pytest.mark.parametrize(
    "bad", ["Mr-Alpha", "-alpha", "a b", "alpha\nProxyCommand x", "[former-server]", "x" * 64]
)
def test_bad_host_names_and_aliases_are_rejected_by_check(db, bad):
    with pytest.raises(errors.CheckViolation):
        f.host(db, bad)
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation):
        f.alias(db, hid, bad)


def test_attributes_must_be_an_object_with_valid_keys(db):
    gid = f.group(db, "cluster")
    for bad in ('"str"', "[1]", "1", '{"Bad Key": 1}'):
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO host (name, entity_type, group_id, attributes) VALUES ('h1', 'server', %s, %s)",
                (gid, bad),
            )
    f.host(db, "h2", group_id=gid, attributes={"rack": "a1"})


# ---------------------------------------------------------------- ssh options and other mirrored rules


def test_forbidden_ssh_keywords_are_rejected(db):
    hid = f.host(db, "mr-alpha-server")
    for kw in ("ProxyCommand", "proxycommand", "LocalCommand", "Match", "Include", "RemoteCommand"):
        with pytest.raises(errors.CheckViolation):
            f.ssh_option(db, hid, kw, "/bin/sh")


def test_newline_in_an_option_value_is_rejected(db):
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation):
        f.ssh_option(db, hid, "HostName", "192.0.2.10\n    ProxyCommand /bin/sh -c id")
    f.ssh_option(db, hid, "HostName", "192.0.2.10")


SQL_RULES = {
    "host_name": "SELECT msm_is_name(%s)",
    "alias": "SELECT msm_is_name(%s)",
    "group_name": "SELECT msm_is_name(%s)",
    "exception_id": "SELECT msm_is_name(%s)",
    "record_name": "SELECT msm_is_name(%s)",
    "ssh_pattern": "SELECT msm_is_ssh_pattern(%s)",
    "ssh_keyword": "SELECT msm_ssh_keyword_ok(%s)",
    "secret_name": "SELECT msm_is_secret_name(%s)",
    "attribute_key": "SELECT msm_is_attribute_key(%s)",
    "text": "SELECT msm_single_line(%s)",
    "comment": "SELECT msm_comment_ok(%s)",
    "markdown_cell": "SELECT msm_markdown_cell_ok(%s)",
}
_DB_ENTRIES = [e for e in CORPUS["entries"] if e["kind"] in SQL_RULES or e["kind"].startswith("ssh_option.")]


@pytest.mark.parametrize("entry", _DB_ENTRIES, ids=lambda e: f"{e['kind']}:{e['payload']}:{e['expect']}")
def test_db_rules_agree_with_validate_on_the_malicious_corpus(rules_db, entry):
    db = rules_db
    value = entry["value"].replace("\x00", "")  # PostgreSQL text cannot hold NUL; the driver refuses it
    if entry["kind"].startswith("ssh_option."):
        ok = db.execute(
            "SELECT msm_ssh_option_ok(%s, %s)", (entry["kind"].split(".", 1)[1], value)
        ).fetchone()[0]
    else:
        ok = db.execute(SQL_RULES[entry["kind"]], (value,)).fetchone()[0]
    try:
        validate.check(entry["kind"], value)
        expected = True
    except validate.ValidationError:
        expected = False
    assert ok is expected
    if "\x00" not in entry["value"]:
        assert ok is (entry["expect"] == "allow")


def test_secret_refs_and_protocol_are_checked(db):
    hid = f.host(db, "mr-alpha-server")
    for bad in (
        {"sudo_secret_ref": "lower_case"},
        {"credential_ref": "X"},
        {"protocol": "telnet"},
        {"port": 0},
    ):
        with pytest.raises(errors.CheckViolation):
            f.access(db, hid, **({"protocol": "ssh"} | bad))


def test_artifact_entry_names_and_texts_are_checked(db):
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation):
        f.artifact_entry(db, hid, "ssh_config", names=["ok", "bad\nMatch all"])
    with pytest.raises(errors.CheckViolation):
        f.artifact_entry(db, hid, "nope", names=["ok"])
    with pytest.raises(errors.CheckViolation):
        db.execute("INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'guard', '{}')")
    db.execute(
        "INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'header', %s)", (["# x"],)
    )


# ---------------------------------------------------------------- provenance (msm_require_sources)


def test_insert_without_a_source_is_rejected(db):
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation, match="missing source for cpu"):
        db.execute("INSERT INTO hardware (host_id, cpu) VALUES (%s, 'example-cpu-1')", (hid,))
    with pytest.raises(errors.CheckViolation, match="missing source for attributes.rack"):
        db.execute(
            "INSERT INTO hardware (host_id, cpu, attributes, sources) VALUES (%s, 'c', %s, %s)",
            (hid, json.dumps({"rack": "a1"}), json.dumps(f.stamp(["cpu"]))),
        )
    f.hardware(db, hid, cpu="example-cpu-1", attributes={"rack": "a1"})


def test_update_with_the_old_source_is_stale_and_a_restamped_one_is_ok(db):
    hid = f.host(db, "mr-alpha-server")
    f.hardware(db, hid, cpu="example-cpu-1", memory_mb=4096)
    with pytest.raises(errors.CheckViolation, match="stale source for cpu") as exc:
        db.execute("UPDATE hardware SET cpu = 'example-cpu-2' WHERE host_id = %s", (hid,))
    assert exc.value.sqlstate == "23514"
    new = f.restamp(db, "hardware", hid, ["cpu"], kind="survey")
    db.execute(
        "UPDATE hardware SET cpu = 'example-cpu-2', sources = %s WHERE host_id = %s", (json.dumps(new), hid)
    )
    assert db.execute(
        "SELECT sources->'cpu'->>'kind' FROM hardware WHERE host_id = %s", (hid,)
    ).fetchone() == ("survey",)
    # an unchanged value needs no new source
    db.execute("UPDATE hardware SET memory_mb = 4096 WHERE host_id = %s", (hid,))


def test_restamped_at_alone_counts_as_a_new_source(db):
    hid = f.host(db, "mr-alpha-server")
    f.os_info(db, hid, kernel="6.1.0")
    new = f.restamp(db, "os_info", hid, ["kernel"], at="2026-02-02T00:00:00Z", kind="import")
    db.execute("UPDATE os_info SET kernel = '6.1.1', sources = %s WHERE host_id = %s", (json.dumps(new), hid))


def test_attribute_changes_need_a_new_source_too(db):
    hid = f.host(db, "mr-alpha-server")
    sid = f.storage(db, hid, mount="/srv", attributes={"export": "rw"})
    with pytest.raises(errors.CheckViolation, match="stale source for attributes.export"):
        db.execute('UPDATE storage_volume SET attributes = \'{"export": "ro"}\' WHERE id = %s', (sid,))


def test_removing_a_value_removes_its_source_key(db):
    hid = f.host(db, "mr-alpha-server")
    iid = f.interface(db, hid, ip="192.0.2.10", mac="00:00:5e:00:53:10", attributes={"vlan": "10"})
    db.execute("UPDATE network_interface SET mac = NULL, attributes = '{}' WHERE id = %s", (iid,))
    keys = db.execute("SELECT sources FROM network_interface WHERE id = %s", (iid,)).fetchone()[0]
    assert "mac" not in keys and "attributes.vlan" not in keys and "ip" in keys


def test_sources_entries_must_be_well_formed(db):
    hid = f.host(db, "mr-alpha-server")
    bad = {"cpu": {"kind": "guess", "ref": "x", "at": "2026-01-01T00:00:00Z"}}
    with pytest.raises(errors.CheckViolation):
        db.execute(
            "INSERT INTO hardware (host_id, cpu, sources) VALUES (%s, 'c', %s)", (hid, json.dumps(bad))
        )


def test_service_rows_are_provenance_checked(db):
    with pytest.raises(errors.CheckViolation, match="missing source"):
        db.execute("INSERT INTO service (name, kind, port) VALUES ('example-api', 'k8s-app', 8080)")
    f.service(db, "example-api", kind="k8s-app", namespace="example", port=8080, lb_ip="198.51.100.10")


def test_factories_stamp_every_fact(db):
    hid = f.host(db, "mr-alpha-server")
    f.interface(db, hid, ip="192.0.2.10", mac="00:00:5e:00:53:10", kind="ethernet", attributes={"vlan": "1"})
    keys = set(db.execute("SELECT sources FROM network_interface").fetchone()[0])
    assert {"ip", "mac", "kind", "ifname", "attributes.vlan"} <= keys


def test_check_violations_name_the_rule_not_the_value(db):
    hid = f.host(db, "mr-alpha-server")
    planted = "zz-planted-value"
    with pytest.raises(psycopg.Error) as exc:
        db.execute("INSERT INTO hardware (host_id, cpu) VALUES (%s, %s)", (hid, planted))
    assert planted not in str(exc.value)


@pytest.mark.parametrize("kw", ["StrictHost\u212aeyChecking", "Pub\u212aeyAuthentication"])
def test_db_refuses_non_ascii_keyword_spellings(rules_db, kw):
    assert rules_db.execute("SELECT msm_ssh_keyword_ok(%s)", (kw,)).fetchone()[0] is False


@pytest.mark.parametrize("value", ["x\u202ey", "x\u2066y", "a\u200bb", "\ufeffbom", "x\u200fy", "a\u2069b"])
def test_db_single_line_refuses_bidi_and_zero_width_like_validate(rules_db, value):
    assert rules_db.execute("SELECT msm_single_line(%s)", (value,)).fetchone()[0] is False
    with pytest.raises(validate.ValidationError):
        validate.check_text(value)


# ---------------------------------------------------------------- B3:r2 sources of unchanged values


def test_update_that_drops_the_source_of_a_still_set_value_is_rejected(db):
    hid = f.host(db, "mr-alpha-server")
    f.hardware(db, hid, cpu="example-cpu-1", memory_mb=4096, attributes={"rack": "a1"})
    with pytest.raises(errors.CheckViolation, match="missing source for ") as exc:
        db.execute("UPDATE hardware SET sources = '{}' WHERE host_id = %s", (hid,))
    assert exc.value.sqlstate == "23514"
    with pytest.raises(errors.CheckViolation, match="missing source for attributes.rack"):
        db.execute("UPDATE hardware SET sources = sources - 'attributes.rack' WHERE host_id = %s", (hid,))
    with pytest.raises(errors.CheckViolation, match="missing source for memory_mb"):
        db.execute("UPDATE hardware SET sources = sources - 'memory_mb' WHERE host_id = %s", (hid,))
    with pytest.raises(errors.CheckViolation, match="missing source for cpu"):
        db.execute("UPDATE hardware SET sources = sources - 'cpu' WHERE host_id = %s", (hid,))


def test_orphan_source_keys_are_rejected_on_insert_and_update(db):
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation, match="orphan source for gpu"):
        db.execute(
            "INSERT INTO hardware (host_id, cpu, sources) VALUES (%s, 'c', %s)",
            (hid, json.dumps(f.stamp(["cpu", "gpu"]))),
        )
    with pytest.raises(errors.CheckViolation, match="orphan source for no_such_column"):
        db.execute(
            "INSERT INTO hardware (host_id, cpu, sources) VALUES (%s, 'c', %s)",
            (hid, json.dumps(f.stamp(["cpu", "no_such_column"]))),
        )
    f.hardware(db, hid, cpu="example-cpu-1")
    with pytest.raises(errors.CheckViolation, match="orphan source for attributes.rack"):
        db.execute(
            "UPDATE hardware SET sources = sources || %s WHERE host_id = %s",
            (json.dumps(f.stamp(["attributes.rack"])), hid),
        )


def test_renaming_an_entity_type_cascades_into_services_without_a_new_source(db):
    f.service(db, "example-api", kind="k8s-app", namespace="example", port=8080)
    db.execute("UPDATE entity_type SET name = 'k8s-application' WHERE name = 'k8s-app'")
    assert db.execute("SELECT kind, sources ? 'kind' FROM service").fetchone() == ("k8s-application", False)


# ------------------------------ B4B5:c1 comment lines and artifact-text grammar

NOT_COMMENTS = ["Match all", "    ProxyCommand none", "X = 1", "import os", "  - name: x", "", " # indented"]


@pytest.mark.parametrize("line", NOT_COMMENTS)
def test_comment_columns_refuse_lines_without_a_leading_hash(db, line):
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation):
        f.artifact_entry(db, hid, "ssh_config", names=["mr-alpha-server"], comment_before=["# ok", line])
    with pytest.raises(errors.CheckViolation):
        db.execute("UPDATE host_group SET ssh_comment = %s", (["# ok", line],))
    for slot in (
        "ssh_config.header",
        "lock_registry.header",
        "lock_registry.exceptions_comment",
        "ssh_sudo.password_login_comment",
        "llm_registry.header",
    ):
        art, sl = slot.split(".")
        if slot in ("llm_registry.header", "lock_registry.header") and line == "":
            continue  # B10-D2, B16-D1 (c): blank lines after the header comments (test below)
        with pytest.raises(errors.CheckViolation):
            db.execute(
                "INSERT INTO artifact_text (artifact, slot, body) VALUES (%s, %s, %s)",
                (art, sl, ["# ok", line]),
            )


def test_the_llm_registry_header_may_end_with_blank_lines(db):
    """B10-D2 (TFIX): the live servers.yaml has a blank line after the header comments."""
    sql = "INSERT INTO artifact_text (artifact, slot, body) VALUES ('llm_registry', 'header', %s)"
    db.execute(sql, (["# a", "# b", "", ""],))
    db.execute("DELETE FROM artifact_text")
    for body in (["", "# a"], ["# a", "", "# b"], [""]):
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute(sql, (body,))
    lock = "INSERT INTO artifact_text (artifact, slot, body) VALUES ('lock_registry', 'header', %s)"
    db.execute(lock, (["# a", ""],))  # B16-D1 (c): server-lock's dump() writes a blank line after its header
    for body in (["", "# a"], ["# a", "", "# b"], [""]):
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute(lock, (body,))
    with pytest.raises(errors.CheckViolation), db.transaction():
        db.execute(
            "INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'header', %s)",
            (["# a", ""],),
        )


def test_comment_columns_accept_hash_lines(db):
    hid = f.host(db, "mr-alpha-server")
    f.artifact_entry(db, hid, "ssh_config", names=["mr-alpha-server"], comment_before=["# ok", "#", "#x"])
    db.execute("UPDATE host_group SET ssh_comment = %s", (["# a", "#"],))
    db.execute(
        "INSERT INTO artifact_text (artifact, slot, body) VALUES ('llm_registry', 'header', %s)", (["# a"],)
    )


@pytest.mark.parametrize(
    "body",
    [
        ["Host *", "    ProxyCommand none"],
        ["Host *", "Match all"],
        ["Host x", "    User svcuser"],
        ["# c", "Host *"],
        ["Host *", "    User  svcuser"],
        ["Host *", "  User svcuser"],
        ["Host *", "    User svcuser x"],
    ],
)
def test_ssh_defaults_slot_follows_the_renderer_grammar(db, body):
    with pytest.raises(errors.CheckViolation):
        db.execute(
            "INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'defaults', %s)", (body,)
        )


# B6:c1a - array literals with a lower bound other than 1 or two dimensions must not hide lines from the rule.
ODD_SHAPED_DEFAULTS = [
    '[0:1]={"    ProxyCommand evil","Host *"}',
    '[-1:1]={"Match all","    ProxyCommand evil","Host *"}',
    '{{"Host *","    ProxyCommand evil"}}',
    '{{"Match all","    ProxyCommand evil"}}',
    '[2:3]={"Host *","    User svcuser"}',
    '{{"Host *","    User svcuser"}}',
]


@pytest.mark.parametrize("literal", ODD_SHAPED_DEFAULTS)
def test_ssh_defaults_slot_refuses_arrays_that_are_not_one_based_and_one_dimensional(db, literal):
    with pytest.raises(errors.CheckViolation):
        db.execute(
            "INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'defaults', %s::text[])",
            (literal,),
        )


@pytest.mark.parametrize(
    "literal",
    ['[0:0]={"# a"}', '{{"# a","# b"}}', '[3:4]={"# a","# b"}'],
)
def test_every_grammar_checked_text_array_must_be_one_based_and_one_dimensional(db, literal):
    hid = f.host(db, "mr-alpha-server")
    gid = db.execute("SELECT group_id FROM host WHERE id = %s", (hid,)).fetchone()[0]
    name_literal = literal.replace('"# a"', '"mr-alpha-server"').replace('"# b"', '"mr-alpha"')
    statements = [
        (
            "INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'header', %s::text[])",
            literal,
        ),
        ("UPDATE host_group SET ssh_comment = %s::text[] WHERE id = " + str(gid), literal),
        ("UPDATE host_group SET vault_intro = %s::text[] WHERE id = " + str(gid), literal),
        ("UPDATE host_group SET vault_columns = %s::text[] WHERE id = " + str(gid), literal),
        (
            "INSERT INTO artifact_entry (artifact, host_id, names, comment_before) "
            f"VALUES ('ssh_config', {hid}, '{{mr-alpha-server}}', %s::text[])",
            literal,
        ),
        (
            f"INSERT INTO artifact_entry (artifact, host_id, names) VALUES ('ssh_sudo', {hid}, %s::text[])",
            name_literal,
        ),
        (
            "INSERT INTO entity_type (name, applies_to, required_facts) VALUES ('x', 'host', %s::text[])",
            literal.replace('"# a"', '"hardware.cpu"').replace('"# b"', '"os.kernel"'),
        ),
    ]
    for sql, value in statements:
        with pytest.raises(errors.CheckViolation), db.transaction():
            db.execute(sql, (value,))


def test_ssh_defaults_slot_accepts_host_star_with_allowed_options(db):
    db.execute(
        "INSERT INTO artifact_text (artifact, slot, body) VALUES ('ssh_config', 'defaults', %s)",
        (["Host *", "    User svcuser", "    ConnectTimeout 10"],),
    )


def test_host_group_stores_the_ssh_blank_line_layout(db):
    gid = f.group(db, "cluster")
    assert (
        db.execute("SELECT ssh_blank_after_comment FROM host_group WHERE id = %s", (gid,)).fetchone()[0]
        is True
    )
    db.execute("UPDATE host_group SET ssh_blank_after_comment = false WHERE id = %s", (gid,))


def test_server_groups_artifact_entries_store_no_comment_lines(db):
    """B6:c1b - a '#' line rendered into Markdown would open a heading."""
    hid = f.host(db, "mr-alpha-server")
    with pytest.raises(errors.CheckViolation):
        f.artifact_entry(db, hid, "server_groups", [], comment_before=["## x"])
    f.artifact_entry(db, hid, "server_groups", [])
