"""T03: secret guard (plan 1.2 'Secret guard', e13) against tests/data/secret_corpus.json.

Secret-shaped values are built at test time from recipes; the repo never holds a secret-shaped literal.
"""

import json
import string
from pathlib import Path

import pytest

from msm_inventory import secret_guard

CORPUS = json.loads(
    (Path(__file__).resolve().parent / "data" / "secret_corpus.json").read_text(encoding="utf-8")
)
B64 = string.ascii_letters + string.digits + "+/"
B64URL = string.ascii_letters + string.digits + "-_"
ALNUM = string.ascii_letters + string.digits
UPPER = string.ascii_uppercase + string.digits


def _seq(alphabet: str, n: int, step: int = 7) -> str:
    return "".join(alphabet[(i * step + 3) % len(alphabet)] for i in range(n))


def build(recipe: dict) -> str:
    if "value" in recipe:
        return recipe["value"]
    gen, n = recipe["gen"], recipe.get("n", 0)
    if gen == "b64":
        body = _seq(B64, n) + recipe.get("pad", "")
    elif gen == "b64url":
        body = _seq(B64URL, n)
    elif gen == "alnum":
        body = _seq(ALNUM, n)
    elif gen == "upper":
        body = _seq(UPPER, n, step=5)
    elif gen == "hex":
        body = "".join("0123456789abcdef"[(i * 5 + 1) % 16] for i in range(n))
        body = body.upper() if recipe.get("case") == "upper" else body
    elif gen == "pem":
        kind = recipe["type"]
        body = "-----BEGIN " + (kind + " " if kind else "") + "PRIVATE" + " KEY-----"
        body = body.lower() if recipe.get("lower") else body
    elif gen == "jwt":
        body = "eyJ" + _seq(B64URL, 20) + ".eyJ" + _seq(B64URL, 30, step=11) + "." + _seq(B64URL, 43, step=13)
    else:
        raise AssertionError(gen)
    return recipe.get("prefix", "") + body + recipe.get("suffix", "")


def _rid(r):
    return json.dumps(r, sort_keys=True)


@pytest.mark.parametrize("recipe", CORPUS["reject_values"], ids=_rid)
def test_secret_shaped_value_is_rejected(recipe):
    value = build(recipe)
    assert secret_guard.is_secret_value(value)
    with pytest.raises(secret_guard.SecretRejected):
        secret_guard.check({"notes": value})


@pytest.mark.parametrize("recipe", CORPUS["allow_values"], ids=_rid)
def test_allowed_value_passes(recipe):
    value = build(recipe)
    assert not secret_guard.is_secret_value(value)
    secret_guard.check({"notes": value, "list": [value]})


def test_hex_upper_case_is_not_exempt_but_lower_40_and_64_are():
    assert not secret_guard.is_secret_value(build({"gen": "hex", "n": 40, "case": "lower"}))
    assert not secret_guard.is_secret_value(build({"gen": "hex", "n": 64, "case": "lower"}))
    assert secret_guard.is_secret_value(build({"gen": "hex", "n": 40, "case": "upper"}))


@pytest.mark.parametrize("key", CORPUS["reject_keys"])
def test_secret_named_key_is_rejected(key):
    assert secret_guard.is_secret_key(key)
    with pytest.raises(secret_guard.SecretRejected) as exc:
        secret_guard.check({"attributes": {key: "x"}})
    assert exc.value.path == f"$.attributes.{key}"


@pytest.mark.parametrize("key", CORPUS["allow_keys"])
def test_allowed_key_passes(key):
    assert not secret_guard.is_secret_key(key)
    secret_guard.check({key: "x"})


def test_secret_key_is_rejected_even_with_an_empty_value():
    # fail closed: a secret-named field has no legitimate place in the inventory
    for value in (None, "", 0, [], {}):
        with pytest.raises(secret_guard.SecretRejected):
            secret_guard.check({"token": value})


def test_path_points_into_nested_lists_and_message_never_contains_the_value():
    value = build({"gen": "b64", "n": 48})
    with pytest.raises(secret_guard.SecretRejected) as exc:
        secret_guard.check({"hosts": [{"name": "a"}, {"attributes": {"x": ["ok", value]}}]})
    assert exc.value.path == "$.hosts[1].attributes.x[1]"
    assert value not in str(exc.value)
    assert str(exc.value) == "secret-shaped value refused at $.hosts[1].attributes.x[1]"


def test_non_string_leaves_pass():
    secret_guard.check({"n": 10**60, "f": 1.5, "b": True, "z": None})


# ---------------------------------------------------------------- B2 rework (s1/s2, r9)


@pytest.mark.parametrize(
    ("key", "norm"),
    [
        ("privateKey", "private_key"),
        ("APIKey", "api_key"),
        ("Api.Key", "api_key"),
        ("x-api-key", "x_api_key"),
        ("password ", "password"),
        ("SessionCookie", "session_cookie"),
        ("__db--pass__", "db_pass"),
        ("to\u212aen", "to_en"),  # non-ASCII is a separator, never case-folded (same in PG)
    ],
)
def test_keys_are_normalised_camel_and_separator_aware(key, norm):
    assert secret_guard.normalize_key(key) == norm


def test_a_secret_shaped_key_is_rejected_by_its_value_shape():
    key = build({"gen": "b64", "n": 44})
    with pytest.raises(secret_guard.SecretRejected):
        secret_guard.check({key: 1})


def test_bytes_values_are_inspected_too():
    with pytest.raises(secret_guard.SecretRejected):
        secret_guard.check({"note": build({"gen": "b64", "n": 48}).encode()})
    secret_guard.check({"note": b"short"})


def test_value_scan_has_no_catastrophic_backtracking():
    import time

    hostile = "1_" * 5000 + "X" + "/a" * 5000 + "-" * 10
    start = time.monotonic()
    secret_guard.is_secret_value(hostile)
    assert time.monotonic() - start < 1.0


# ---------------------------------------------------------------- B4B5 rework (s3: ReDoS, s4: gaps)

# Worst-case shapes for every rule of the guard, each 10k characters: runs that almost form an identifier or a
# path (the old IDENT_RE/PATH_RE backtracked exponentially on them), repeated rule prefixes ('sk-', 'eyJ',
# 'BEGIN ', '://', 'SHA256:', 'authorization:') that make a backtracking matcher rescan the rest of the input.
REDOS_INPUTS = {
    "ident_almost": ("aa_" * 3400)[:9999] + "+",
    "kebab_camel": ("ab-" * 3333) + "aB",
    "path_almost": ("/ab_cd" * 1666) + "/aB+",
    "sk_repeat": "sk-" * 3334,
    "jwt_repeat": "eyJ" * 3334,
    "jwt_long": "eyJ" + "a" * 9997,
    "pem_repeat": "BEGIN " * 1667,
    "pem_long": "begin " + "a" * 9994,
    "url_colons": "://" + ":" * 9997,
    "url_repeat": "://a:" * 2000,
    "fingerprint_repeat": "SHA256:" * 1429,
    "run_39": ("a" * 39 + " ") * 250,
    "auth_repeat": "authorization:" * 715,
    "upper_words": ("AB-" * 3333) + "a",
    "separators": "-" * 10000,
    "slashes": "/" * 10000,
    "camel_path": ("/AbcDef" * 1429) + "Q",  # P2-D7: CamelCase path words
    "camel_humps": "/a/" + "Abcd" * 2500 + "/b",
}


@pytest.mark.parametrize("name", sorted(REDOS_INPUTS))
def test_every_rule_is_linear_on_10k_worst_case_inputs(name):
    import time

    value = REDOS_INPUTS[name]
    assert len(value) >= 9999
    for fn in (secret_guard.is_secret_value, secret_guard.is_secret_key, secret_guard.normalize_key):
        start = time.perf_counter()
        fn(value)
        elapsed = time.perf_counter() - start
        assert elapsed < 0.05, f"{fn.__name__}({name}) took {elapsed * 1000:.1f} ms"


def test_long_runs_are_never_exempt_and_huge_values_are_refused():
    ident = "-".join(["abc"] * 80)  # 319 chars, a valid identifier shape, but longer than MAX_EXEMPT_RUN
    assert len(ident) > secret_guard.MAX_EXEMPT_RUN
    assert secret_guard.is_secret_value(ident)
    assert not secret_guard.is_secret_value("-".join(["abc"] * 20))
    assert secret_guard.is_secret_value("x " * (secret_guard.MAX_VALUE_CHARS // 2 + 1))


def test_identifier_and_path_exemption_rules_are_unchanged():
    ok = [
        "llm-gpu-server-example-review-lane-alpha-beta-gamma",
        "MR_ALPHA_SERVER_EXAMPLE_SUDO_PASSWORD_REFERENCE_X",
        "/srv/models/example-review/llm-gpu-server-alpha/delta",
        "//srv/models/Example/llm-gpu-server-alpha-beta-gamma//",
        "aa_bb_cc_dd_ee_ff_gg_hh_ii_jj_kk_ll_mm_nn_oo_pp",
    ]
    bad = [
        "llm-gpu-server-example-review-lane-alpha-betaGamma",  # camelCase word is not a word
        "-llm-gpu-server-example-review-lane-alpha-beta-gamma",  # leading separator
        "llm-gpu-server-example-review-lane-alpha-beta-gamma-",  # trailing separator
        "llm+gpu-server-example-review-lane-alpha-beta-gamma",  # '+' is no separator
        "/srv/models/example-review/llm-gpu-server-alpha/delta+",
        "ab-" + "x" * 37,  # two words only and an alphanumeric stretch > 32
    ]
    for s in ok:
        assert not secret_guard.is_secret_value(s), s
    for s in bad:
        assert secret_guard.is_secret_value(s), s


# ---------------------------------------------------------------- P2-D7 B3: CamelCase path words


def test_p2d7_camel_case_path_words_are_exempt():
    """A '/'-path segment word may be CamelCase (NAS app dirs, e.g. a Container Manager share path)."""
    ok = [
        "/volume9/appdata/ContainerManager/all_shares/omega-box",
        "/volume9/@appdata/OmegaStation/all_shares/epsilon-photo",
        "/srv/PhotoStation6/EtaArchive/zeta-share/theta",
        "//srv/OmegaBox/AlphaBetaGamma/all_shares/epsilon-photo//",
    ]
    for s in ok:
        assert not secret_guard.is_secret_value(s), s


def test_p2d7_camel_case_words_outside_paths_and_bad_humps_stay_refused():
    bad = [
        "pkg-OmegaApplicationService-notification_send",  # an identifier: the plain word rule only
        "llm-gpu-server-example-review-lane-alpha-betaGamma",
        "/srv/ABCdefGhi/omega/all_shares/epsilon-photo-box",  # 'ABCdef' is no hump sequence
        "/srv/omega/EtaArchive/zeta-share/theta-boxQ",  # trailing single upper-case letter
        "/srv/OmegaAb/EtaArchive/zeta-share/theta-boxes",  # hump 'Ab' shorter than 3 letters
        "/srv/AlphaBetaGammaDeltaEpsilonZetaEtaThetaIota/x",  # alphanumeric stretch > 32
        "/srv/Omega+Box/EtaArchive/zeta-share/theta-boxes",  # '+' is never a path
    ]
    for s in bad:
        assert secret_guard.is_secret_value(s), s


def test_p2d7_random_tokens_are_still_refused():
    """Seeded random secrets of 40-64 chars (base64, base64url, alphanumeric, '/'-joined mixed-case chunks):
    the CamelCase path rule must not exempt a single one."""
    import random

    rnd = random.Random(20261210)  # noqa: S311 - test data, not a secret
    exempt = []
    for i in range(4000):
        n = 40 + i % 25
        alphabet = (B64, B64URL, ALNUM)[i % 3]
        token = "".join(rnd.choice(alphabet) for _ in range(n))
        if i % 4 == 3:  # path-shaped: mixed-case chunks of 5-12 letters joined by '/'
            chunks = [
                "".join(rnd.choice(string.ascii_letters) for _ in range(rnd.randint(5, 12))) for _ in range(6)
            ]
            token = "/" + "/".join(chunks)
        if not secret_guard.is_secret_value(token):
            exempt.append(token)
    assert exempt == []


# ---------------------------------------------------------------- P2-D7 rework R8 / R9 (review of PR #7)

# R8: a CamelCase hump carries at most 4 trailing digits; R9: a word of TOKEN_WORD_MIN+ chars with a digit is
# a token, never a word (paths and identifiers alike; it closes the pre-existing 32-hex-in-path exemption of
# 0003).
R8_R9_REFUSED = [
    "/a/Abc1234567890123Def4567890123456/b-c-d-e-f-g",  # the reviewer's example (unbounded digit tail)
    "/volume9/appdata/PhotoStation12345/all_shares/omega-box",  # 5 digits after a hump
    "/api/keys/0123456789abcdef0123456789abcdef/item",  # 32 hex in a path (pre-existing exemption)
    "/api/keys/0123456789abcdef01234567/item-omega",  # 24 hex
    "/srv/k3j4h5g6f7d8s9a0q1w2e3r4t5y6/omega-box",  # 30-char base36 mix in a path
    "svc-0123456789abcdef0123456789abcdef-key-omega",  # 32 hex inside an identifier
    "/srv/omega/123456789012345678901234/epsilon-box",  # 24 digits
    "/srv/OmegaStation6ContainerManager/all_shares/x",  # a 32-char CamelCase word with a digit
]
R8_R9_EXEMPT = [
    "/volume9/appdata/PhotoStation1234/all_shares/omega-box",  # 4 digits after a hump
    "/srv/PhotoStation6/EtaArchive/zeta-share/theta",
    "/var/lib/kubelet/pods/0f8e2c1a-1b2c-4d5e-8f90-a1b2c3d4e5f6/volumes",  # UUID words stay words
    "/srv/abc123def456ghi789jkl01/omega-box-share",  # a 23-char mixed word (below TOKEN_WORD_MIN)
    "/srv/averyveryverylongdirectoryname/omega-box",  # letters only, 30 chars
    "llm-gpu-server-example-review-lane-alpha-beta",
    "/volume9/appdata/ContainerManager/all_shares/omega-box",
]


@pytest.mark.parametrize("value", R8_R9_REFUSED)
def test_p2d7_r8_r9_token_shaped_words_are_refused(value):
    assert len(value) >= 40  # a shorter run is never checked at all
    assert secret_guard.is_secret_value(value), value


@pytest.mark.parametrize("value", R8_R9_EXEMPT)
def test_p2d7_r8_r9_real_path_and_identifier_words_stay_exempt(value):
    assert len(value) >= 40
    assert not secret_guard.is_secret_value(value), value


def test_p2d7_r8_r9_bounds_are_named_constants():
    assert secret_guard.CAMEL_HUMP_RE == r"[A-Z][a-z]{2,}[0-9]{0,4}"
    assert secret_guard.TOKEN_WORD_MIN == 24
