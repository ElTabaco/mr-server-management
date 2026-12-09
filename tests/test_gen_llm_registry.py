"""T29A: servers.yaml generator (plan 1.5, 1.6 'LLM record contract', A1, e2, e8, c2-a1).

render_llm_registry(snapshot): header slot + llm_record.rebuild + yamltags.to_native + yaml.safe_dump with
server-registry.py's arguments; validated before rendering, re-parsed (parsers/llm_registry) after.
Paths: tmp_path only.
"""

import copy
import json
from pathlib import Path

import pytest

from msm_inventory.generators import RenderError
from msm_inventory.generators import llm_registry as gen
from msm_inventory.generators.llm_registry import render_llm_registry, write_llm_registry
from msm_inventory.parsers import llm_registry as parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
GOLDEN = (FIX / "servers.yaml").read_text(encoding="utf-8")
CORPUS = json.loads((Path(__file__).resolve().parent / "data" / "malicious_corpus.json").read_text("utf-8"))
TOKEN = "ghp_" + "Ab1" * 12  # vendor token shape, built at run time


def _snap() -> dict:
    return copy.deepcopy(EXPECTED)


def _llm(snap, name="mr-beta-server") -> dict:
    return next(h for h in snap["hosts"] if h["name"] == name)["llm"]


def _header(snap) -> dict:
    return next(t for t in snap["artifact_texts"] if (t["artifact"], t["slot"]) == ("llm_registry", "header"))


def test_render_is_byte_equal_to_the_fixture_incl_unquoted_date():
    text = render_llm_registry(EXPECTED)
    assert text == GOLDEN
    assert "      last_verified_at: 2026-01-15\n" in text


def test_output_reparses_to_the_rebuilt_records():
    reg = parser.parse(render_llm_registry(EXPECTED))
    assert [r.record_name for r in reg.records] == ["mr-beta-server", "delta-server"]
    assert reg.header == _header(EXPECTED)["body"].split("\n")


def test_records_follow_sort_order_then_name():
    snap = _snap()
    _llm(snap)["sort_order"] = 99
    reg = parser.parse(render_llm_registry(snap))
    assert [r.record_name for r in reg.records] == ["delta-server", "mr-beta-server"]


def test_no_records_and_no_header():
    snap = _snap()
    for h in snap["hosts"]:
        h["llm"] = None
    snap["artifact_texts"] = [t for t in snap["artifact_texts"] if t["artifact"] != "llm_registry"]
    assert render_llm_registry(snap) == "servers: {}\n"


def test_a_hardware_edit_appears_via_its_ref():
    snap = _snap()
    host = next(h for h in snap["hosts"] if h["name"] == "mr-beta-server")
    host["hardware"]["cpu"] = "example-cpu-9"
    assert "      cpu: example-cpu-9\n" in render_llm_registry(snap)


def _inject(snap, where, value):
    if where == "record_name":
        _llm(snap)["record_name"] = value
    elif where == "text":
        _llm(snap)["objective"] = value
    elif where == "literal":
        _llm(snap)["layout"][0][1][0][1] = value  # server.host literal
    elif where == "key":
        _llm(snap)["layout"].append([value, "x"])
    else:
        _header(snap)["body"] = value


PAYLOADS = [
    ("text", "a\nservers: {}"),
    ("text", "a\rb"),
    ("text", "nul\x00"),
    ("text", "sep\u2028x"),
    ("literal", "x\n- y"),
    ("key", "k\nservers"),
    ("header", "# ok\nservers: {}"),
    ("header", "not a comment"),
    ("record_name", "[former-server]"),
    ("text", TOKEN),
    ("literal", TOKEN),
]


@pytest.mark.parametrize(("where", "value"), PAYLOADS)
def test_malicious_values_are_render_errors_without_echo(where, value):
    snap = _snap()
    _inject(snap, where, value)
    with pytest.raises(RenderError) as info:
        render_llm_registry(snap)
    assert value not in str(info.value)


KIND_TO_WHERE = {"record_name": "record_name", "text": "text", "comment": "header"}
MALICIOUS = [e for e in CORPUS["entries"] if e["expect"] == "reject" and e["kind"] in KIND_TO_WHERE]


@pytest.mark.parametrize("entry", MALICIOUS, ids=lambda e: f"{e['kind']}:{e['payload']}")
def test_every_malicious_corpus_value_is_a_render_error(entry):
    snap = _snap()
    _inject(snap, KIND_TO_WHERE[entry["kind"]], entry["value"])
    with pytest.raises(RenderError):
        render_llm_registry(snap)


def test_a_record_that_cannot_be_rebuilt_is_a_render_error():
    snap = _snap()
    _llm(snap)["model"] = None  # layout $ref llm_server.model has no value
    with pytest.raises(RenderError):
        render_llm_registry(snap)


def test_a_malformed_tag_is_a_render_error():
    snap = _snap()
    _llm(snap)["layout"][-1][1] = {"$yaml": "date", "v": "2026-02-30"}
    with pytest.raises(RenderError):
        render_llm_registry(snap)


def test_a_reparse_mismatch_is_a_render_error(monkeypatch):
    real = parser.parse

    def drifted(text):
        reg = real(text)
        reg.records.reverse()
        return reg

    monkeypatch.setattr(gen.parser, "parse", drifted)
    with pytest.raises(RenderError, match="re-parse"):
        render_llm_registry(EXPECTED)


def test_write_is_atomic_and_refusals_change_nothing(tmp_path):
    target, state = tmp_path / "servers.yaml", tmp_path / "state"
    assert write_llm_registry(target, EXPECTED, state_dir=state) == "written"
    assert target.read_text(encoding="utf-8") == GOLDEN
    assert write_llm_registry(target, EXPECTED, state_dir=state) == "unchanged"
    bad = _snap()
    _llm(bad)["objective"] = "a\nb"
    with pytest.raises(RenderError):
        write_llm_registry(target, bad, state_dir=state)
    assert target.read_text(encoding="utf-8") == GOLDEN


# ---------------------------------------------------------------- B11:g1 / B11-D1 (TFIX)


def _with_detail(detail: str) -> dict:
    snap = _snap()
    host = next(h for h in snap["hosts"] if h["name"] == "mr-beta-server")
    host["events"][0]["detail"]["item"]["detail"] = detail
    return snap


@pytest.mark.parametrize("offset", range(0, 110, 3))
def test_a_long_note_with_hash_words_renders_at_every_offset(offset):
    lead = "lead " * (offset // 5) + "y" * (offset % 5)  # no 33+ alnum run (secret shape)
    detail = lead + " " + " ".join(f"merged PR #{n} for #{n + 7}" for n in range(40))
    text = render_llm_registry(_with_detail(detail))
    reg = parser.parse(text)
    assert reg.records[0].record["history"]["changes"][0]["detail"] == detail
    assert render_llm_registry(_with_detail(detail)) == text


def test_a_note_up_to_16384_characters_renders_and_longer_is_refused():
    words = ("lorem ipsum dolor #7 " * 1000)[:16384]
    text = render_llm_registry(_with_detail(words))
    assert parser.parse(text).records[0].record["history"]["changes"][0]["detail"] == words
    with pytest.raises(RenderError) as info:
        render_llm_registry(_with_detail(words + "z"))
    assert "16384" in str(info.value) and "lorem" not in str(info.value)


def test_a_key_keeps_the_tight_text_cap():
    snap = _snap()
    llm = _llm(snap)
    llm["layout"].append(["k" * 2001, "value"])
    with pytest.raises(RenderError):
        render_llm_registry(snap)
