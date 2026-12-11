"""T07: migrations/0003_guards.sql - msm_reject_secrets() mirrors msm_inventory.secret_guard (e13)."""

import itertools
import time
from pathlib import Path

import factories as f
import psycopg
import pytest
from psycopg import errors
from psycopg.types.json import Jsonb
from test_secret_guard import CORPUS, build

from msm_inventory import secret_guard

EXEMPT = {"backup_run", "schema_migrations"}
_ids = itertools.count(1)


@pytest.fixture(scope="module")
def db(pg_server):
    dsn = pg_server.create_db()
    try:
        with f.migrated(dsn) as conn:
            yield conn
    finally:
        pg_server.drop_db(dsn)


def _insert_host_attrs(conn, attrs: dict) -> None:
    f.host(conn, f"corpus-{next(_ids)}", attributes=Jsonb(attrs))


def _insert_exception_fields(conn, fields: dict) -> None:
    conn.execute(
        "INSERT INTO lock_exception (id, fields) VALUES (%s, %s)", (f"corpus-{next(_ids)}", Jsonb(fields))
    )


TARGETS = {"host.attributes": _insert_host_attrs, "lock_exception.fields": _insert_exception_fields}


def _db_rejects(conn, target: str, doc: dict) -> bool:
    try:
        TARGETS[target](conn, doc)
    except errors.CheckViolation as exc:
        assert "secret-shaped value refused at $." in str(exc), str(exc)
        return True
    return False


def _python_rejects(doc: dict) -> bool:
    try:
        secret_guard.check(doc)
    except secret_guard.SecretRejected:
        return True
    return False


def test_every_table_but_the_exempt_ones_carries_the_trigger(db):
    tables = {r[0] for r in db.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")}
    guarded = {
        r[0]
        for r in db.execute(
            "SELECT c.relname FROM pg_trigger t JOIN pg_class c ON c.oid = t.tgrelid"
            " WHERE t.tgname = 'msm_reject_secrets' AND NOT t.tgisinternal"
        )
    }
    assert tables >= EXEMPT
    assert guarded == tables - EXEMPT


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("recipe", CORPUS["reject_values"] + CORPUS["allow_values"], ids=lambda r: str(r))
def test_values_are_rejected_exactly_like_secret_guard(db, target, recipe):
    doc = {"note": build(recipe)}
    expected = recipe in CORPUS["reject_values"]
    assert _python_rejects(doc) is expected
    assert _db_rejects(db, target, doc) is expected


@pytest.mark.parametrize("target", TARGETS)
@pytest.mark.parametrize("key", CORPUS["reject_keys"] + CORPUS["allow_keys"])
def test_keys_are_rejected_exactly_like_secret_guard(db, target, key):
    doc = {key: "harmless"}
    expected = key in CORPUS["reject_keys"]
    assert _python_rejects(doc) is expected
    if not expected and not key.islower():
        pytest.skip("not a valid attribute key (CHECK), unrelated to the secret rule")
    assert _db_rejects(db, target, doc) is expected


def test_nested_values_and_keys_are_found_and_the_path_is_named(db):
    value = build({"gen": "b64", "n": 48})
    with pytest.raises(errors.CheckViolation) as exc:
        _insert_host_attrs(db, {"layout": [{"x": 1}, {"deep": value}]})
    assert "$.attributes.layout[1].deep" in str(exc.value)
    assert value not in str(exc.value)
    with pytest.raises(errors.CheckViolation, match=r"\$\.fields\.nested\.db_password"):
        _insert_exception_fields(db, {"nested": {"db_password": 1}})


def test_plain_columns_are_guarded_too(db):
    hid = f.host(db, f"corpus-{next(_ids)}")
    pem = build({"gen": "pem", "type": "RSA"})
    with pytest.raises(errors.CheckViolation, match=r"\$\.role"):
        db.execute("UPDATE host SET role = %s WHERE id = %s", (pem, hid))
    with pytest.raises(errors.CheckViolation, match=r"\$\.detail\.text"):
        f.event(db, hid, kind="note", detail={"text": build({"gen": "b64", "n": 40})})


def test_exempt_backup_run_accepts_its_digest_and_message(db):
    db.execute(
        "INSERT INTO backup_run (started_at, status, sha256, message) VALUES (now(), 'ok', %s, %s)",
        ("f" * 64, build({"gen": "b64", "n": 40})),
    )


def test_the_core_dataset_shapes_still_pass(db):
    hid = f.host(db, f"corpus-{next(_ids)}")
    f.access(db, hid, protocol="ssh", sudo_secret_ref="MR_ALPHA_SUDO_PASSWORD", password_login=True)
    f.hardware(db, hid, cpu="example-cpu-1")
    db.execute(
        "INSERT INTO lock_audit (ts_text, action, host_text, source, natural_key)"
        " VALUES ('t', 'add', 'h', 'import', %s)",
        ("d" * 64 + ":1",),
    )
    db.execute("INSERT INTO setting (key, value) VALUES ('ui.theme', %s)", (Jsonb({"name": "dark"}),))
    with pytest.raises(psycopg.Error, match=r"\$\.value\.api_key"):
        db.execute("INSERT INTO setting (key, value) VALUES ('ui.extra', %s)", (Jsonb({"api_key": "x"}),))


def test_a_secret_shaped_key_is_rejected_like_secret_guard(db):
    key = build({"gen": "b64", "n": 44})
    assert _python_rejects({key: 1})
    assert _db_rejects(db, "lock_exception.fields", {key: 1})


@pytest.mark.parametrize(
    ("key", "norm"),
    [
        ("privateKey", "private_key"),
        ("APIKey", "api_key"),
        ("x-api-key", "x_api_key"),
        ("password ", "password"),
        ("to\u212aen", "to_en"),
        ("__db--pass__", "db_pass"),
    ],
)
def test_key_normalisation_is_identical_in_the_db(db, key, norm):
    assert secret_guard.normalize_key(key) == norm
    assert db.execute("SELECT msm_normalize_key(%s)", (key,)).fetchone()[0] == norm


def test_every_python_rule_constant_is_copied_verbatim_into_0003():
    text = (Path(__file__).resolve().parent.parent / "migrations" / "0003_guards.sql").read_text(
        encoding="utf-8"
    )
    for name in (
        "NON_ALNUM_RE",
        "CAMEL1_RE",
        "CAMEL2_RE",
        "SK_STRONG_RE",
        "VENDOR_SHAPE_RE",
        "JWT_RE",
        "FINGERPRINT_RE",
        "RUN_RE",
        "HEX_DIGEST_RE",
        "LONG_STRETCH_RE",
        "SK_RE",
        "URL_CRED_RE",
        "AUTH_HEADER_RE",
        "PEM_STRETCH_RE",
        "WORD_UPPER_RE",
        "WORD_LOWER_RE",
        "HAS_LOWER_RE",
        "SEP_RE",
        "SLASH_RE",
        "KEY_PHRASE_RE",
        "REDACTED_KEY",
    ):
        assert f"'{getattr(secret_guard, name)}'" in text or getattr(secret_guard, name) in text, name
    assert "(" + "|".join(secret_guard.SECRET_SUBSTRINGS) + ")" in text
    assert (
        "PEM_BEGIN" not in text
        and f"'{secret_guard.PEM_BEGIN}'" in text
        and f"'{secret_guard.PEM_KEY}'" in text
    )
    for limit in (secret_guard.MAX_EXEMPT_RUN, secret_guard.MAX_VALUE_CHARS):
        assert f"> {limit}" in text, limit
    for words in (secret_guard.SECRET_TOKENS, secret_guard.REF_SUFFIXES):
        assert "ARRAY[" + ", ".join(f"'{w}'" for w in words) + "]" in text


def test_p2d7_the_camel_case_path_rule_is_copied_verbatim_into_0005():
    """B3 (P2-D7): 0005 replaces the run exemption; the hump regex and the hump minimum are the Python ones,
    and the plain word rule of 0003 stays unchanged (identifiers are not relaxed)."""
    text = (Path(__file__).resolve().parent.parent / "migrations" / "0005_survey_cpu_guard.sql").read_text(
        encoding="utf-8"
    )
    assert f"'{secret_guard.CAMEL_HUMP_RE}'" in text
    assert f">= {secret_guard.MIN_CAMEL_HUMPS}" in text
    assert f"'{secret_guard.WORD_LOWER_RE}'" in text and f"'{secret_guard.WORD_UPPER_RE}'" in text
    assert "CREATE OR REPLACE FUNCTION msm_secret_run_exempt(r text)" in text


@pytest.mark.parametrize(
    "value",
    [
        "/volume9/appdata/ContainerManager/all_shares/omega-box",
        "/srv/PhotoStation6/EtaArchive/zeta-share/theta",
        "/srv/ABCdefGhi/omega/all_shares/epsilon-photo-box",
        "pkg-OmegaApplicationService-notification_send",
        "/srv/OmegaAb/EtaArchive/zeta-share/theta-boxes",
        "/srv/omega/EtaArchive/zeta-share/theta-boxQ",
        "/srv/AlphaBetaGammaDeltaEpsilonZetaEtaThetaIota/x",
    ],
)
def test_p2d7_camel_case_path_rule_has_python_db_parity(db, value):
    py = secret_guard.is_secret_value(value)
    assert db.execute("SELECT msm_is_secret_value(%s)", (value,)).fetchone()[0] is py
    assert _db_rejects(db, "host.attributes", {"note": value}) is py


def test_no_column_name_of_a_guarded_table_trips_the_key_rule(db):
    cols = db.execute(
        "SELECT table_name, column_name FROM information_schema.columns WHERE table_schema = 'public'"
        " AND table_name <> ALL (%s)",
        (sorted(EXEMPT),),
    ).fetchall()
    assert cols
    assert [c for c in cols if secret_guard.is_secret_key(c[1])] == []
    assert [c for c in cols if db.execute("SELECT msm_is_secret_key(%s)", (c[1],)).fetchone()[0]] == []


@pytest.mark.parametrize("name", sorted(__import__("test_secret_guard").REDOS_INPUTS))
def test_db_guard_is_linear_on_10k_worst_case_inputs(db, name):
    """B4B5:s3 - the trigger functions finish each worst-case input in < 100 ms. B6:t1 - measured on the
    client around the statement: a server-side clock_timestamp() - statement_timestamp() in the same SELECT
    reads 0 for the first executions on a connection (the IMMUTABLE calls are folded before it starts)."""
    from test_secret_guard import REDOS_INPUTS

    value = REDOS_INPUTS[name]

    def timed(v: str) -> tuple:
        started = time.perf_counter()
        row = db.execute(
            "SELECT msm_is_secret_value(%(v)s) = %(py)s, msm_is_secret_key(%(v)s) = %(pyk)s",
            {"v": v, "py": secret_guard.is_secret_value(v), "pyk": secret_guard.is_secret_key(v)},
        ).fetchone()
        return row, time.perf_counter() - started

    timed("warm-up")
    row, elapsed = timed(value)
    _, baseline = timed("a" * len(value))  # B7:t1 - same size, no pattern work: the CI load cancels out
    assert row[0] and row[1], "Python and the DB disagree"
    assert elapsed < 0.1 or elapsed < 20 * baseline, (
        f"{name}: {elapsed * 1000:.1f} ms vs {baseline * 1000:.1f}"
    )


# ---------------------------------------------------------------- P2-D7 rework R8 / R9: parity


def test_p2d7_r8_r9_the_token_word_rule_is_copied_verbatim_into_0005():
    text = (Path(__file__).resolve().parent.parent / "migrations" / "0005_survey_cpu_guard.sql").read_text(
        encoding="utf-8"
    )
    for const in ("CAMEL_HUMP_RE", "DIGIT_RE"):
        assert f"'{getattr(secret_guard, const)}'" in text, const
    assert f"length(w.x) >= {secret_guard.TOKEN_WORD_MIN}" in text
    assert "CREATE OR REPLACE FUNCTION msm_secret_segment_ok(s text)" in text


def test_p2d7_r8_r9_python_db_parity_on_the_review_values(db):
    from test_secret_guard import R8_R9_EXEMPT, R8_R9_REFUSED

    for value in R8_R9_REFUSED + R8_R9_EXEMPT:
        py = secret_guard.is_secret_value(value)
        assert db.execute("SELECT msm_is_secret_value(%s)", (value,)).fetchone()[0] is py, value
    assert all(secret_guard.is_secret_value(v) for v in R8_R9_REFUSED)


def _fuzz_values(seed: int, n: int) -> list[str]:
    """Seeded near-miss values: random tokens, '/'-paths and '-'-identifiers built from words, CamelCase humps
    with 0-6 trailing digits, hex / digit / base36 words of 16-32 chars."""
    import random
    import string

    rnd = random.Random(seed)  # noqa: S311 - test data, not a secret

    def word() -> str:
        kind = rnd.randrange(7)
        if kind == 0:
            return "".join(rnd.choice(string.ascii_lowercase) for _ in range(rnd.randint(2, 12)))
        if kind == 1:
            return "".join(rnd.choice("0123456789abcdef") for _ in range(rnd.randint(16, 32)))
        if kind == 2:
            return "".join(
                rnd.choice(string.ascii_lowercase + string.digits) for _ in range(rnd.randint(16, 32))
            )
        if kind == 3:
            humps = rnd.randint(1, 4)
            return "".join(
                rnd.choice(string.ascii_uppercase)
                + "".join(rnd.choice(string.ascii_lowercase) for _ in range(rnd.randint(1, 6)))
                + "".join(rnd.choice(string.digits) for _ in range(rnd.randint(0, 6)))
                for _ in range(humps)
            )
        if kind == 4:
            return "".join(rnd.choice(string.digits) for _ in range(rnd.randint(4, 30)))
        if kind == 5:
            return "".join(
                rnd.choice(string.ascii_uppercase + string.digits) for _ in range(rnd.randint(2, 10))
            )
        return "".join(rnd.choice(string.ascii_letters + string.digits) for _ in range(rnd.randint(3, 20)))

    out = []
    for i in range(n):
        shape = i % 4
        if shape == 0:
            out.append("/" + "/".join(word() for _ in range(rnd.randint(2, 6))))
        elif shape == 1:
            out.append(rnd.choice("-_").join(word() for _ in range(rnd.randint(3, 6))))
        elif shape == 2:
            out.append("/" + "/".join(rnd.choice("-_").join(word() for _ in range(2)) for _ in range(3)))
        else:
            alphabet = string.ascii_letters + string.digits + "+/_-"
            out.append("".join(rnd.choice(alphabet) for _ in range(rnd.randint(40, 70))))
    return out


def test_p2d7_r8_seeded_python_db_parity_fuzz(db):
    """The reviewer's R8 fix: a seeded fuzz of the run exemption, Python against the DB function."""
    values = _fuzz_values(20261211, 3000)
    rows = db.execute(
        "SELECT v, msm_is_secret_value(v) FROM unnest(%s::text[]) WITH ORDINALITY AS t(v, i) ORDER BY i",
        (values,),
    ).fetchall()
    mismatches = [v for v, dbv in rows if dbv is not secret_guard.is_secret_value(v)]
    assert mismatches == []
    assert {secret_guard.is_secret_value(v) for v in values} == {True, False}  # both outcomes are exercised
