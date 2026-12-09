"""T29B: Server-Groups generator (plan 1.8 per-group vault blocks, A1, e2, c2-a7, c2-p2; marker form B5-n1).

One block per group, in place of that group's legacy table or old block:
`<!-- msm:begin group=<g> sha256=<sha256 of the body> -->` ... `<!-- msm:end group=<g> -->`. Prose outside the
blocks stays byte-identical; a block body that no longer matches its marker hash is a hand edit
(refused unless overwrite); a new group gets a new section, a deleted group loses its block (reported).
convert_legacy(text) turns each legacy table into a block in place and checks that every legacy row is still
there.
"""

import copy
import json
from pathlib import Path

import pytest

from msm_inventory.generators import RenderError
from msm_inventory.generators import server_groups as gen
from msm_inventory.generators.server_groups import (
    HandEditError,
    convert_legacy,
    render_server_groups,
    write_server_groups,
)
from msm_inventory.parsers import server_groups as parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
LEGACY = (FIX / "Server-Groups.md").read_text(encoding="utf-8")
GENERATED = (FIX / "Server-Groups.generated.md").read_text(encoding="utf-8")
CORPUS = json.loads((Path(__file__).resolve().parent / "data" / "malicious_corpus.json").read_text("utf-8"))


def _snap() -> dict:
    return copy.deepcopy(EXPECTED)


def _host(snap, name) -> dict:
    return next(h for h in snap["hosts"] if h["name"] == name)


def _outside_blocks(text: str) -> list[str]:
    out, inside = [], False
    for line in text.split("\n"):
        if parser.BEGIN_RE.fullmatch(line):
            inside = True
            continue
        if parser.END_RE.fullmatch(line):
            inside = False
            continue
        if not inside and not line.startswith("|"):
            out.append(line)
    return out


# ---------------------------------------------------------------- golden


def test_render_into_the_legacy_fixture_is_byte_equal_to_the_generated_fixture():
    result = render_server_groups(EXPECTED, LEGACY)
    assert result.text == GENERATED
    assert (result.appended, result.removed) == ([], [])


def test_render_into_the_generated_file_is_a_fixed_point():
    assert render_server_groups(EXPECTED, GENERATED).text == GENERATED


def test_prose_outside_the_blocks_is_byte_identical():
    snap = _snap()
    _host(snap, "mr-beta-server")["vault_row"]["cells"]["Role/Status"] = "LLM inference, busy"
    own = GENERATED.replace(
        "- **MAC:** 00:00:5e:00:53:20", "- **MAC:** 00:00:5e:00:53:20  \n- own  note `x|y`"
    )
    text = render_server_groups(snap, own).text
    assert _outside_blocks(text) == _outside_blocks(own)
    assert "| mr-beta-server | 192.0.2.20 | svcuser | ssh key, sudo | LLM inference, busy |" in text


def test_marker_hash_is_the_sha256_of_the_body():
    doc = parser.parse(render_server_groups(EXPECTED, LEGACY).text)
    assert [g.block.group for g in doc.groups] == ["cluster", "compute", "media", "lab", "spare"]
    assert all(g.block.ok for g in doc.groups)


def test_cells_escape_pipes_and_backslashes_and_reparse_equal():
    snap = _snap()
    _host(snap, "mr-alpha-server")["vault_row"]["cells"]["Role/Status"] = "a|b \\ c\\"
    doc = parser.parse(render_server_groups(snap, GENERATED).text)
    alpha = next(r for g in doc.groups for r in g.rows if r.host == "mr-alpha-server")
    assert alpha.cells["Role/Status"] == "a|b \\ c\\"


# ---------------------------------------------------------------- hand edits


def test_an_edited_block_body_is_a_hand_edit_error():
    edited = GENERATED.replace("| control node, active |", "| control node, retired |")
    with pytest.raises(HandEditError, match="cluster"):
        render_server_groups(EXPECTED, edited)


def test_overwrite_rewrites_a_hand_edited_block():
    edited = GENERATED.replace("| control node, active |", "| control node, retired |")
    assert render_server_groups(EXPECTED, edited, overwrite=True).text == GENERATED


def test_write_refuses_a_hand_edit_and_changes_nothing(tmp_path):
    target, state = tmp_path / "Server-Groups.md", tmp_path / "state"
    edited = GENERATED.replace("| storage, not a K8s node |", "| storage |")
    target.write_text(edited, encoding="utf-8")
    with pytest.raises(HandEditError):
        write_server_groups(target, EXPECTED, state_dir=state)
    assert target.read_text(encoding="utf-8") == edited
    status, result = write_server_groups(target, EXPECTED, state_dir=state, overwrite=True)
    assert status == "written" and target.read_text(encoding="utf-8") == GENERATED
    assert write_server_groups(target, EXPECTED, state_dir=state)[0] == "unchanged"


def test_write_needs_the_existing_file(tmp_path):
    with pytest.raises(RenderError):
        write_server_groups(tmp_path / "absent.md", EXPECTED, state_dir=tmp_path / "state")


# ---------------------------------------------------------------- new / deleted groups


def test_a_new_group_is_appended_as_a_section_after_the_last_group_section():
    snap = _snap()
    snap["groups"].append(
        {
            **copy.deepcopy(snap["groups"][0]),
            "name": "omega",
            "sort_order": 60,
            "vault": {
                "heading": "## omega",
                "intro": ["Omega test hosts."],
                "columns": ["Host", "IP", "Note"],
            },
        }
    )
    eta = _host(snap, "mr-eta-device")
    eta["group"] = "omega"
    eta["vault_row"]["cells"]["Note"] = "moved"
    result = render_server_groups(snap, GENERATED)
    assert result.appended == ["omega"] and result.removed == []
    text = result.text
    assert text.index("## spare") < text.index("## omega") < text.index("## Notes")
    doc = parser.parse(text)
    omega = next(g for g in doc.groups if g.heading == "## omega")
    assert omega.intro == ["Omega test hosts."] and omega.block.group == "omega" and omega.block.ok
    eta_ip = "192.0.2.50 (wlan7, hostname `eta-box`) = eta-box, lab container host"  # P2-D5: note kept
    assert [r.cells for r in omega.rows] == [{"Host": "mr-eta-device", "IP": eta_ip, "Note": "moved"}]
    lab = next(g for g in doc.groups if g.heading == "## lab")
    assert lab.rows == []
    assert render_server_groups(snap, text).text == text  # fixed point


def test_a_group_without_vault_layout_gets_the_default_columns():
    snap = _snap()
    snap["groups"].append(
        {**copy.deepcopy(snap["groups"][0]), "name": "omega", "sort_order": 60, "vault": None}
    )
    doc = parser.parse(render_server_groups(snap, GENERATED).text)
    omega = next(g for g in doc.groups if g.heading == "## omega")
    assert omega.columns == ["Host", "IP", "User", "Access", "Role/Status"] and omega.intro == []


def test_a_deleted_group_loses_its_block_and_is_reported():
    snap = _snap()
    snap["groups"] = [g for g in snap["groups"] if g["name"] != "spare"]
    result = render_server_groups(snap, GENERATED)
    assert result.removed == ["spare"]
    assert "group=spare" not in result.text
    assert "## spare\n\nNo hosts yet.\n\n## Notes" in result.text  # heading + prose stay, block gone
    parser.parse(result.text)


# ---------------------------------------------------------------- malicious values


PAYLOADS = [
    ("cell", "a -->"),
    ("cell", "<!-- msm:end group=cluster -->"),
    ("cell", "a\nb"),
    ("cell", "a\u2028b"),
    ("column", "Role\n| x"),
    ("column", "x -->"),
    ("heading", "## omega\n| Host |"),
    ("heading", "Omega without hashes"),
    ("intro", "| Host | IP |"),
    ("intro", "<!-- msm:begin group=omega sha256=" + "0" * 64 + " -->"),
    ("intro", "## other"),
    ("group", "[former-server]"),
]


def _inject(snap, where, value):
    if where == "cell":
        _host(snap, "mr-alpha-server")["vault_row"]["cells"]["Role/Status"] = value
    elif where == "column":
        snap["groups"][0]["vault"]["columns"][-1] = value
    else:
        new = {**copy.deepcopy(snap["groups"][0]), "name": "omega", "sort_order": 60}
        new["vault"] = {"heading": "## omega", "intro": [], "columns": ["Host"]}
        if where == "heading":
            new["vault"]["heading"] = value
        elif where == "intro":
            new["vault"]["intro"] = [value]
        else:
            new["name"] = value
        snap["groups"].append(new)


@pytest.mark.parametrize(("where", "value"), PAYLOADS)
def test_malicious_cells_and_texts_are_render_errors(where, value):
    snap = _snap()
    _inject(snap, where, value)
    with pytest.raises(RenderError) as info:
        render_server_groups(snap, GENERATED)
    assert value not in str(info.value)


MALICIOUS = [e for e in CORPUS["entries"] if e["expect"] == "reject" and e["kind"] == "markdown_cell"]


@pytest.mark.parametrize("entry", MALICIOUS, ids=lambda e: e["payload"])
def test_every_malicious_markdown_cell_is_a_render_error(entry):
    snap = _snap()
    _inject(snap, "cell", entry["value"])
    with pytest.raises(RenderError):
        render_server_groups(snap, GENERATED)


def test_a_broken_target_file_is_a_render_error():
    with pytest.raises(RenderError):
        render_server_groups(EXPECTED, GENERATED.replace("<!-- msm:end group=lab -->\n", ""))


def test_a_reparse_mismatch_is_a_render_error(monkeypatch):
    real = parser.parse
    calls = {"n": 0}

    def drifted(text):
        calls["n"] += 1
        doc = real(text)
        if calls["n"] > 1:
            doc.groups[0].rows.reverse()
        return doc

    monkeypatch.setattr(gen.parser, "parse", drifted)
    with pytest.raises(RenderError, match="re-parse"):
        render_server_groups(EXPECTED, GENERATED)


# ---------------------------------------------------------------- convert_legacy


def test_convert_legacy_wraps_each_table_in_place():
    assert convert_legacy(LEGACY) == GENERATED
    assert convert_legacy(GENERATED) == GENERATED  # blocks stay as they are


def test_convert_legacy_keeps_every_row_and_normalises_the_table():
    loose = LEGACY.replace("| mr-gamma-nas | 192.0.2.30 |", "|mr-gamma-nas|192.0.2.30 |").replace(
        "|---|---|---|---|---|\n| mr-alpha", "| --- | --- | --- | --- | --- |\n| mr-alpha"
    )
    text = convert_legacy(loose)
    assert text == GENERATED
    before = {r.host: r.cells for g in parser.parse(loose).groups for r in g.rows}
    after = {r.host: r.cells for g in parser.parse(text).groups for r in g.rows}
    assert after == before


def test_convert_legacy_refuses_a_heading_that_is_no_group_name():
    text = LEGACY.replace("## lab\n", "## Lab Hosts\n")
    with pytest.raises(RenderError):
        convert_legacy(text)
