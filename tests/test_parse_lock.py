"""T18: parser package (ParseError) + server-lock registry and audit.log parsers (plan 1.2, 1.7, 0 facts 1-2).

Every expectation comes from tests/fixtures/synthetic/dataset.json or expected_snapshot.json (c2-a2).
"""

import json
from pathlib import Path

import pytest

from msm_inventory.parsers import ParseError, lock_audit, lock_registry

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
REGISTRY = (FIX / "registry.yaml").read_text(encoding="utf-8")
AUDIT = (FIX / "audit.log").read_text(encoding="utf-8")


def _parsed():
    return lock_registry.parse(REGISTRY)


# ---------------------------------------------------------------- ParseError


def test_parse_error_carries_the_line_number():
    err = ParseError(7, "bad value")
    assert (err.line_no, err.msg) == (7, "bad value")
    assert str(err) == "line 7: bad value"
    assert isinstance(err, ValueError)


# ---------------------------------------------------------------- registry


def test_registry_header_settings_and_exceptions_comment():
    reg = _parsed()
    assert reg.header == DATASET["texts"]["lock_registry.header"]
    assert reg.version == DATASET["settings"]["lock.version"]
    assert reg.default_state == DATASET["settings"]["lock.default_state"]
    assert reg.exceptions_comment == DATASET["texts"]["lock_registry.exceptions_comment"]


def test_registry_hosts_match_the_dataset_in_file_order():
    reg = _parsed()
    assert [h["name"] for h in reg.hosts] == [h["name"] for h in DATASET["hosts"]]
    for got, want in zip(reg.hosts, DATASET["hosts"], strict=True):
        assert got["aliases"] == want["aliases"]
        assert got["ip"] == want["ip"]
        assert got["group"] == want["group"]
        assert lock_registry.host_lock(got) == want["lock"]


def test_registry_host_lock_equals_the_expected_snapshot_lock():
    expected = {h["name"]: h["lock"] for h in EXPECTED["hosts"]}
    for host in _parsed().hosts:
        lock = dict(expected[host["name"]])
        lock.pop("lock_seq")
        assert lock_registry.host_lock(host) == lock


def test_registry_key_order_is_kept_including_extra_keys():
    alpha = _parsed().hosts[0]
    assert list(alpha) == [*lock_registry.HOST_FIELDS, *DATASET["hosts"][0]["lock"]["extra_order"]]
    assert all(
        list(h)[: len(lock_registry.HOST_FIELDS)] == list(lock_registry.HOST_FIELDS) for h in _parsed().hosts
    )


def test_registry_exceptions_keep_fields_and_field_order():
    got = [lock_registry.exception_record(e) for e in _parsed().exceptions]
    want = [
        {"id": e["id"], "fields": e["fields"], "field_order": e["field_order"]}
        for e in EXPECTED["lock_exceptions"]
    ]
    assert got == want
    assert [list(r["fields"]) for r in got] == [r["field_order"] for r in got]


def _lines():
    return REGISTRY.split("\n")


def _replace(old: str, new: str, count: int = 1) -> str:
    assert old in REGISTRY
    return REGISTRY.replace(old, new, count)


def _line_no(text: str, needle: str) -> int:
    return next(i for i, line in enumerate(text.split("\n"), 1) if needle in line)


@pytest.mark.parametrize(
    ("old", "new", "needle"),
    [
        ('    ip: "192.0.2.10"', '    ip: "192.0.2.10', '    ip: "192.0.2.10'),  # truncated JSON
        ('    ip: "192.0.2.10"', "    ip 192.0.2.10", "    ip 192.0.2.10"),  # no 'key: value'
        ('    ip: "192.0.2.10"', '   ip: "192.0.2.10"', '   ip: "192.0.2.10"'),  # bad indent
        ('    note: "example maintenance window"', '    note: "a #b"', '    note: "a'),  # ' #' stripped
        ('    group: "cluster"', '    aliases: ["x"]', '    aliases: ["x"]'),  # duplicate key
        ("version: 1", "version: 2", "version: 2"),
        ('default_state: "LOCKED"', 'default_state: "UNLOCKED"', "default_state"),
        ("version: 1", "colour: 1", "colour: 1"),  # unknown top-level key
        (
            '  - name: "mr-gamma-nas"',
            '  - ip: "192.0.2.30"',
            '  - ip: "192.0.2.30"',
        ),  # item must start with name
        ('  - id: "example-general"', '  - purpose: "x"', '  - purpose: "x"'),  # exception must start with id
    ],
)
def test_malformed_registry_lines_raise_parse_error_with_the_line_number(old, new, needle):
    text = _replace(old, new)
    with pytest.raises(ParseError) as exc:
        lock_registry.parse(text)
    assert exc.value.line_no == _line_no(text, needle)


def test_registry_missing_sections_fail_closed():
    with pytest.raises(ParseError):
        lock_registry.parse("\n".join(line for line in _lines() if not line.startswith("version")))
    with pytest.raises(ParseError):
        lock_registry.parse(REGISTRY.split("\nhosts:")[0] + "\n")
    with pytest.raises(ParseError):
        lock_registry.parse("")


def test_registry_parse_error_never_echoes_the_value():
    planted = "zz-planted-registry-value"
    text = _replace('    ip: "192.0.2.10"', f'    ip: "{planted}')
    with pytest.raises(ParseError) as exc:
        lock_registry.parse(text)
    assert planted not in str(exc.value)


# ---------------------------------------------------------------- audit.log


def test_audit_lines_match_the_expected_snapshot():
    entries = lock_audit.parse(AUDIT)
    want = EXPECTED["lock_audit"]
    assert [e.line for e in entries] == [w["line"] for w in want]
    assert [e.key_order for e in entries] == [w["key_order"] for w in want]
    assert [e.natural_key for e in entries] == [w["natural_key"] for w in want]
    assert [e.line_no for e in entries] == list(range(1, len(want) + 1))


def test_identical_audit_lines_get_increasing_natural_key_suffixes():
    line = AUDIT.splitlines()[4]
    entries = lock_audit.parse("\n".join([line, line, AUDIT.splitlines()[0], line]) + "\n")
    keys = [e.natural_key for e in entries]
    assert keys[0].endswith(":1") and keys[1].endswith(":2") and keys[3].endswith(":3")
    assert len({k.split(":")[0] for k in keys}) == 2
    assert keys[0] == lock_audit.natural_key(json.loads(line), 1)


def test_unknown_host_line_is_kept_with_its_host_text():
    known = {h["name"]: h["name"] for h in DATASET["hosts"]}
    known |= {a: h["name"] for h in DATASET["hosts"] for a in h["aliases"]}
    entries = lock_audit.parse(AUDIT, known_hosts=known)
    hosts_in_lines = [line.get("host") for line in DATASET["audit"]]
    orphan = [h for h in hosts_in_lines if h is not None and h not in known]
    assert orphan, "the dataset must contain an unknown-host line"
    for entry, raw in zip(entries, hosts_in_lines, strict=True):
        assert entry.host_text == raw
        assert entry.host == (known.get(raw) if raw is not None else None)
    assert sum(1 for e in entries if e.host is None and e.host_text is not None) == len(orphan)


def test_audit_columns_split_known_keys_from_details():
    entries = lock_audit.parse(AUDIT)
    unlock = next(e for e, raw in zip(entries, DATASET["audit"], strict=True) if raw["action"] == "unlock")
    cols = unlock.columns()
    raw = unlock.line
    assert cols["ts_text"] == raw["ts"] and cols["action"] == "unlock" and cols["by_user"] == raw["by"]
    assert cols["task"] == raw["task"] and cols["authorization_text"] == raw["authorization"]
    assert cols["host_text"] == raw["host"] and cols["previous_state"] == raw["previous_state"]
    add = entries[0].columns()
    assert add["details"] == {k: entries[0].line[k] for k in ("aliases", "group", "ip", "state")}
    assert add["key_order"] == entries[0].key_order


@pytest.mark.parametrize(
    "bad",
    ["not json", "[1, 2]", '{"action": "add"}', '{"ts": "t"}', "", '{"ts": 1, "action": "add"}'],
)
def test_malformed_audit_line_raises_parse_error_with_the_line_number(bad):
    rows = AUDIT.splitlines()
    rows.insert(3, bad)
    with pytest.raises(ParseError) as exc:
        lock_audit.parse("\n".join(rows) + "\n")
    assert exc.value.line_no == 4


def test_audit_parse_error_never_echoes_the_line():
    planted = "zz-planted-audit-value"
    with pytest.raises(ParseError) as exc:
        lock_audit.parse(f'{{"ts": "{planted}"\n')
    assert planted not in str(exc.value)


# ---------------------------------------------------------------- B4B5 rework (r9 malformed JSON values)


@pytest.mark.parametrize(
    "raw",
    [
        '{"ts":"\\ud800","action":"x"}',
        '{"ts":"t","action":"x","n":NaN}',
        '{"ts":"t","action":"x","n":Infinity}',
        '{"ts":"t","action":"x","n":' + "[" * 100000 + "]" * 100000 + "}",
        '{"ts":"t","action":"x","n":1e999}',
        '{"ts":"t","action":"x","n":[-1e999]}',
    ],
    ids=["lone_surrogate", "nan", "infinity", "deep_nesting", "overflow", "neg_overflow"],
)
def test_malformed_audit_lines_raise_parse_error(raw):
    with pytest.raises(ParseError) as exc:
        lock_audit.parse(AUDIT + raw + "\n")
    assert exc.value.line_no == AUDIT.count("\n") + 1


@pytest.mark.parametrize("value", ["NaN", "-Infinity", "[" * 100000 + "]" * 100000, "1e999", "[-1e999]"])
def test_malformed_registry_values_raise_parse_error(value):
    text = REGISTRY.replace("version: 1", f"version: {value}", 1)
    assert text != REGISTRY
    with pytest.raises(ParseError):
        lock_registry.parse(text)


# ---------------------------------------------------------------- B16-D1 (c), (b): the real forms


def test_b16_d1_the_blank_line_after_the_header_is_part_of_the_header():
    """server-lock's dump() writes HEADER (ending in a newline) + "\\n".join(...): one blank line follows."""
    text = (FIX / "registry.yaml").read_text(encoding="utf-8")
    assert "# Format: version 1\n\nversion: 1\n" in text
    reg = lock_registry.parse(text)
    assert reg.header[-1] == "" and reg.header[:-1] == [x for x in reg.header if x]
    tight = lock_registry.parse(text.replace("# Format: version 1\n\n", "# Format: version 1\n"))
    assert tight.header == reg.header[:-1]


def test_b16_d1_a_comment_after_the_header_blank_is_not_header():
    text = (FIX / "registry.yaml").read_text(encoding="utf-8")
    with pytest.raises(ParseError):
        lock_registry.parse(text.replace("# Format: version 1\n\n", "# Format: version 1\n\n# stray\n"))


def test_b16_d1_an_audit_value_with_an_escaped_line_feed_is_kept_as_data():
    rows = lock_audit.parse((FIX / "audit.log").read_text(encoding="utf-8"))
    multi = [r for r in rows if "\n" in (r.line.get("authorization") or "")]
    assert len(multi) == 1 and multi[0].columns()["authorization_text"].count("\n") == 1


@pytest.mark.parametrize("depth", [65, 100, 900])
def test_an_audit_line_nested_deeper_than_the_cap_is_a_parse_error(depth):
    """T56 CI round 2: Python 3.14.10's json decoder parses 100000 levels, then json.dumps overflowed the C
    stack. The parser caps nesting itself (64 levels), independent of the interpreter's recursion handling."""
    raw = '{"ts":"t","action":"x","n":' + "[" * depth + "]" * depth + "}"
    with pytest.raises(ParseError) as exc:
        lock_audit.parse(AUDIT + raw + "\n")
    assert exc.value.line_no == AUDIT.count("\n") + 1


def test_an_audit_line_at_the_nesting_cap_still_parses():
    raw = '{"ts":"t","action":"x","n":' + "[" * 63 + "]" * 63 + "}"
    assert lock_audit.parse(AUDIT + raw + "\n")[-1].line["action"] == "x"
