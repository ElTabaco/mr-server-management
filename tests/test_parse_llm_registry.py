"""T21: servers.yaml parser - PyYAML safe_load -> yamltags.to_tagged -> llm_record.split (plan 1.6, c2-a1).

Expectations come from tests/fixtures/synthetic/dataset.json / expected_snapshot.json (c2-a2).
"""

import ast
import builtins
import json
from pathlib import Path

import pytest

from msm_inventory import llm_record
from msm_inventory.parsers import ParseError, llm_registry

ROOT = Path(__file__).resolve().parent.parent
FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
TEXT = (FIX / "servers.yaml").read_text(encoding="utf-8")
LLM_HOSTS = sorted((h for h in DATASET["hosts"] if h["llm"]), key=lambda h: h["llm"]["sort_order"])
EXPECTED_BY_RECORD = {h["llm"]["record_name"]: h for h in EXPECTED["hosts"] if h["llm"]}


def _replace(old: str, new: str) -> str:
    assert old in TEXT
    return TEXT.replace(old, new, 1)


def test_header_slot_and_record_order():
    reg = llm_registry.parse(TEXT)
    assert reg.header == DATASET["texts"]["llm_registry.header"]
    assert [r.record_name for r in reg.records] == [h["llm"]["record_name"] for h in LLM_HOSTS]


def test_parsed_tagged_records_equal_the_dataset_records():
    reg = llm_registry.parse(TEXT)
    for rec, host in zip(reg.records, LLM_HOSTS, strict=True):
        assert rec.record == host["llm"]["record"]
        assert json.dumps(rec.record) == json.dumps(host["llm"]["record"])  # key order too


def test_unquoted_date_arrives_as_a_date_tag():
    beta = next(
        r for r in llm_registry.parse(TEXT).records if r.record_name == LLM_HOSTS[0]["llm"]["record_name"]
    )
    assert beta.record["verification"]["last_verified_at"] == {"$yaml": "date", "v": "2026-01-15"}


def test_split_output_equals_the_expected_snapshot_llm_entries():
    for rec in llm_registry.parse(TEXT).records:
        want = EXPECTED_BY_RECORD[rec.record_name]
        parts = rec.parts
        assert parts == llm_record.split(rec.record)
        llm = dict(want["llm"])
        for key in ("record_name", "sort_order", "revision"):
            llm.pop(key)
        assert parts["checklist"] == llm.pop("checklist")
        assert parts["layout"] == llm.pop("layout")
        assert parts["columns"]["llm_server"] == llm
        for table, key in (("hardware", "hardware"), ("os_info", "os")):
            facts = {k: v for k, v in (want[key] or {}).items() if k not in ("attributes", "sources")}
            assert parts["columns"][table] == facts
        assert parts["events"] == [{k: v for k, v in e.items() if k != "source"} for e in want["events"]]


def test_missing_pyyaml_names_the_requirements_file(monkeypatch):
    real_import = builtins.__import__

    def no_yaml(name, *args, **kwargs):
        if name == "yaml" or name.startswith("yaml."):
            raise ImportError("No module named 'yaml'")
        return real_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", no_yaml)
    with pytest.raises(llm_registry.YamlUnavailable, match=r"requirements/cli-yaml\.txt"):
        llm_registry.parse(TEXT)


def test_module_imports_pyyaml_lazily_only():
    tree = ast.parse(
        (ROOT / "src" / "msm_inventory" / "parsers" / "llm_registry.py").read_text(encoding="utf-8")
    )
    top_level = [n for n in tree.body if isinstance(n, ast.Import | ast.ImportFrom)]
    names = {a.name for n in top_level for a in n.names} | {
        n.module for n in top_level if isinstance(n, ast.ImportFrom)
    }
    assert "yaml" not in names


def test_no_split_or_rebuild_implementation_outside_llm_record():
    offenders = []
    for path in (ROOT / "src").rglob("*.py"):
        if path.name == "llm_record.py":
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.FunctionDef) and node.name in ("split", "rebuild"):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
            if isinstance(node, ast.Name) and node.id in ("COLUMN_MAP", "CHECKLIST_REF", "EVENTS_REF"):
                offenders.append(f"{path.relative_to(ROOT)}:{node.lineno}")
    assert offenders == []


# ---------------------------------------------------------------- fail closed


@pytest.mark.parametrize(
    ("old", "new"),
    [
        ("servers:\n", "hosts:\n"),  # wrong root key
        ("servers:\n", "servers:\nextra: 1\n"),  # a second root key would be lost
        (
            "      context: 32768\n",
            "      context: 32768\n      context: 1\n",
        ),  # duplicate key (safe_load keeps last)
        ("      state: LLM_ACTIVE\n", "      state: [unclosed\n"),  # invalid YAML
        ("      state: LLM_ACTIVE\n", "      state: !!python/object:os.system x\n"),  # unsafe tag
        (
            "      state: LLM_ACTIVE\n",
            "      # a comment that a regeneration would drop\n      state: LLM_ACTIVE\n",
        ),
        ("  mr-beta-server:\n", "  Bad Name:\n"),  # record name rule
        ("      state: LLM_ACTIVE\n", "      state: !!binary aGVsbG8=\n"),  # bytes have no wire form
        ("      state: LLM_ACTIVE\n", "      $ref: x\n      state: LLM_ACTIVE\n"),  # reserved key
    ],
)
def test_bad_documents_raise_parse_error(old, new):
    with pytest.raises(ParseError) as exc:
        llm_registry.parse(_replace(old, new))
    assert exc.value.line_no >= 1


def test_record_that_is_not_a_mapping_fails_closed_with_its_line():
    text = TEXT.replace("  delta-server:\n", "  delta-server: 5\n  other-server:\n", 1)
    with pytest.raises(ParseError) as exc:
        llm_registry.parse(text)
    assert exc.value.line_no == text.split("\n").index("  delta-server: 5") + 1


def test_parse_error_never_echoes_the_value():
    planted = "zz-planted-yaml-value"
    with pytest.raises(ParseError) as exc:
        llm_registry.parse(_replace("      state: LLM_ACTIVE\n", f"      state: [{planted}\n"))
    assert planted not in str(exc.value)


# ------------------------------ B4B5 rework (r2/y1 aliases, r3 malformed input)

HEADER = "# h\n"


def _bounded_parse(text: str, seconds: float = 2.0):
    """Parse with a wall-clock bound: a hang becomes a test failure instead of a stuck suite."""
    import signal

    def _alarm(signum, frame):
        raise TimeoutError("parser did not return")

    old = signal.signal(signal.SIGALRM, _alarm)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        return llm_registry.parse(text)
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, old)


def _bomb(levels: int = 25) -> str:
    lines = ["servers:", "  a:", "    l0: &l0 [x]"]
    lines += [f"    l{i}: &l{i} [*l{i - 1}, *l{i - 1}]" for i in range(1, levels)]
    return HEADER + "\n".join(lines) + "\n"


MALFORMED = {
    "self_ref_sequence": HEADER + "servers:\n  a:\n    x: &v [*v]\n",
    "self_ref_mapping": HEADER + "servers:\n  a: &v\n    x: *v\n",
    "alias_fan_out": _bomb(),
    "plain_alias": HEADER + "servers:\n  a:\n    x: &v 1\n    y: *v\n",
    "merge_key_record": HEADER + "servers:\n  a:\n    <<: {x: 1}\n",
    "merge_key_root": HEADER + "<<: {servers: {a: {x: 1}}}\n",
    "impossible_date": HEADER + "servers:\n  a:\n    last_verified: 2026-13-45\n",
    "bad_int_tag": HEADER + "servers:\n  a:\n    n: !!int abc\n",
    "huge_int": HEADER + "servers:\n  a:\n    n: " + "9" * 5000 + "\n",
    "deep_nesting": HEADER + "servers:\n  a:\n    x: " + "[" * 3000 + "]" * 3000 + "\n",
    "deep_block_nesting": HEADER
    + "servers:\n  a:\n"
    + "".join("  " * (i + 2) + f"k{i}:\n" for i in range(80)),
    "document_marker": HEADER + "---\nservers:\n  a:\n    x: 1\n",
}


@pytest.mark.parametrize("name", sorted(MALFORMED))
def test_malformed_yaml_raises_parse_error_quickly(name):
    with pytest.raises(ParseError) as exc:
        _bounded_parse(MALFORMED[name])
    assert exc.value.line_no >= 1


# ---------------------------------------------------------------- B10-D2 (TFIX): blank line after the header


def test_blank_lines_after_the_header_are_part_of_the_header_slot():
    reg = llm_registry.parse("# a\n# b\n\nservers: {}\n")
    assert reg.header == ["# a", "# b", ""]
    assert llm_registry.parse("# a\nservers: {}\n").header == ["# a"]


def test_a_comment_after_the_blank_line_is_refused():
    with pytest.raises(ParseError):
        llm_registry.parse("# a\n\n# b\nservers: {}\n")


# ---------------------------------------------------------------- B11:g1 / B11-D1 (TFIX): folded '#' lines


def _hash_words(offset: int) -> str:
    """A long single-line note whose words start with '#' - safe_dump folds it (width 100)."""
    words = " ".join(f"merged PR #{n} and issue #{n + 1}" for n in range(30))
    return "lead " * (offset // 5) + "x" * (offset % 5) + " " + words


def _folded_hash_docs():
    import yaml

    out = []
    for offset in range(0, 110):
        record = {
            "history": {"changes": [{"at": "2026-01-01", "action": "note", "detail": _hash_words(offset)}]}
        }
        text = yaml.safe_dump({"servers": {"omega-box": record}}, sort_keys=False, width=100)
        if any(line.lstrip().startswith("#") for line in text.split("\n")):
            out.append((offset, text))
    return out


def test_a_folded_scalar_line_starting_with_hash_is_no_comment():
    docs = _folded_hash_docs()
    assert len(docs) >= 10  # the fold really puts '#' first on a continuation line
    for offset, text in docs:
        reg = llm_registry.parse(text)
        detail = reg.records[0].record["history"]["changes"][0]["detail"]
        assert detail == _hash_words(offset), offset


def test_a_real_indented_comment_is_still_refused():
    text = "servers:\n  omega-box:\n    # a comment that a regeneration would drop\n    state: idle\n"
    with pytest.raises(ParseError) as info:
        llm_registry.parse(text)
    assert info.value.line_no == 3


def test_a_comment_line_after_a_folded_scalar_is_still_refused():
    _offset, text = _folded_hash_docs()[0]
    text = text.replace("servers:\n", "servers:\n# trailing note\n", 1)
    with pytest.raises(ParseError):
        llm_registry.parse(text)


def test_the_fixture_carries_a_folded_hash_line_and_a_long_note():
    lines = TEXT.split("\n")
    header = DATASET["texts"]["llm_registry.header"]
    assert any(line.lstrip().startswith("#") for line in lines[len(header) :])
    reg = llm_registry.parse(TEXT)

    def strings(value):
        if isinstance(value, str):
            yield value
        elif isinstance(value, dict):
            for item in value.values():
                yield from strings(item)
        elif isinstance(value, list):
            for item in value:
                yield from strings(item)

    assert max(len(s) for r in reg.records for s in strings(r.record)) > 2000


@pytest.mark.parametrize("style", ["|", ">"])
def test_b13_g1_a_comment_line_right_after_a_block_scalar_is_refused(style):
    text = (
        f"servers:\n  omega-box:\n    note: {style}\n      line one\n"
        "    # a comment a regeneration would drop\n    state: idle\n"
    )
    with pytest.raises(ParseError) as info:
        llm_registry.parse(text)
    assert info.value.line_no == 5
