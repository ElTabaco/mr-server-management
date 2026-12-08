"""T21A: msm_inventory.yamltags - YAML-only types <-> JSON wire form (plan 1.6 'LLM record contract')."""

import ast
import datetime as dt
import math
from pathlib import Path

import pytest

from msm_inventory import snapshot, yamltags

REPO = Path(__file__).resolve().parent.parent
UTC = dt.UTC
CET = dt.timezone(dt.timedelta(hours=1))


def same(a, b) -> bool:
    """Equality that also compares type() of every leaf and treats nan == nan."""
    if type(a) is not type(b):
        return False
    if isinstance(a, float) and math.isnan(a):
        return math.isnan(b)
    if isinstance(a, dict):
        return list(a) == list(b) and all(same(a[k], b[k]) for k in a)
    if isinstance(a, list):
        return len(a) == len(b) and all(same(x, y) for x, y in zip(a, b, strict=True))
    if isinstance(a, dt.datetime):
        return a == b and a.tzinfo == b.tzinfo
    return a == b


SAMPLES = [
    "text",
    1,
    True,
    None,
    1.5,
    dt.date(2026, 1, 15),
    dt.datetime(2026, 1, 15, 10, 30, 0),
    dt.datetime(2026, 1, 15, 10, 30, 0, 123456, tzinfo=UTC),
    dt.datetime(2026, 1, 15, 10, 30, tzinfo=CET),
    math.inf,
    -math.inf,
    math.nan,
    {"a": [1, {"b": dt.date(2026, 1, 1)}, [math.inf]], "z": {"y": None}},
]


@pytest.mark.parametrize("value", SAMPLES, ids=repr)
def test_round_trip_keeps_value_and_leaf_types(value):
    tagged = yamltags.to_tagged(value)
    assert same(yamltags.to_native(tagged), value)


def test_wire_form_of_each_tag():
    assert yamltags.to_tagged(dt.date(2026, 1, 15)) == {"$yaml": "date", "v": "2026-01-15"}
    assert yamltags.to_tagged(dt.datetime(2026, 1, 15, 10, 0, tzinfo=UTC)) == {
        "$yaml": "timestamp",
        "v": "2026-01-15T10:00:00+00:00",
    }
    assert yamltags.to_tagged(math.inf) == {"$yaml": "float", "v": "inf"}
    assert yamltags.to_tagged(-math.inf) == {"$yaml": "float", "v": "-inf"}
    assert yamltags.to_tagged(math.nan) == {"$yaml": "float", "v": "nan"}
    assert yamltags.to_tagged({"k": [1, "x"]}) == {"k": [1, "x"]}


def test_tag_kinds_match_the_snapshot_contract():
    assert set(yamltags.TAG_KINDS) == set(snapshot.TAG_KINDS)
    doc = {"x": yamltags.to_tagged([dt.date(2026, 1, 1), math.nan, dt.datetime(2026, 1, 1)])}
    checker = snapshot._Checker()  # noqa: SLF001 - contract check only
    snapshot._check_tags(checker, "$", doc)  # noqa: SLF001
    assert checker.issues == []


@pytest.mark.parametrize(
    "bad",
    [
        b"bytes",
        {1, 2},
        (1, 2),
        frozenset(),
        object(),
        {"$yaml": "x"},
        {"a": {"$yaml": 1}},
        {1: "int key"},
        3j,
    ],
    ids=repr,
)
def test_non_json_types_and_reserved_keys_raise_tag_error(bad):
    with pytest.raises(yamltags.TagError):
        yamltags.to_tagged(bad)


@pytest.mark.parametrize(
    "bad",
    [
        {"$yaml": "date"},
        {"$yaml": "date", "v": "2026-13-01"},
        {"$yaml": "date", "v": "2026-01-15", "x": 1},
        {"$yaml": "timestamp", "v": "yesterday"},
        {"$yaml": "float", "v": "1.5"},
        {"$yaml": "python/object", "v": "x"},
        {"$yaml": "date", "v": 20260115},
        [1, {"$yaml": "bogus", "v": ""}],
    ],
    ids=repr,
)
def test_malformed_tags_raise_tag_error(bad):
    with pytest.raises(yamltags.TagError):
        yamltags.to_native(bad)


def test_to_native_never_mutates_its_input():
    tagged = {"a": [{"$yaml": "date", "v": "2026-01-15"}]}
    yamltags.to_native(tagged)
    assert tagged == {"a": [{"$yaml": "date", "v": "2026-01-15"}]}


@pytest.mark.parametrize("name", ["yamltags.py", "llm_record.py"])
def test_modules_are_stdlib_only_under_the_system_python(name, tmp_path):
    import subproc

    tree = ast.parse((REPO / "src" / "msm_inventory" / name).read_text(encoding="utf-8"))
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    import sys

    assert mods <= set(sys.stdlib_module_names) | {"msm_inventory", "__future__"}, mods
    module = name.removesuffix(".py")
    res = subproc.run_tool(
        "python", [subproc.SYSTEM_PYTHON, "-c", f"import msm_inventory.{module}; print('ok')"], {}, tmp_path
    )
    assert res.returncode == 0 and res.stdout.strip() == "ok", res.stderr
