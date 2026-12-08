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


def build(recipe: dict) -> str:
    if "value" in recipe:
        return recipe["value"]
    gen, n = recipe["gen"], recipe.get("n", 0)
    if gen == "b64":
        body = "".join(B64[(i * 7 + 3) % len(B64)] for i in range(n)) + recipe.get("pad", "")
    elif gen == "hex":
        body = "".join("0123456789abcdef"[(i * 5 + 1) % 16] for i in range(n))
        body = body.upper() if recipe.get("case") == "upper" else body
    elif gen == "pem":
        kind = recipe["type"]
        body = "-----BEGIN " + (kind + " " if kind else "") + "PRIVATE" + " KEY-----"
    else:
        raise AssertionError(gen)
    return recipe.get("prefix", "") + body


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
