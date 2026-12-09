"""T22: Server-Groups.md parser - legacy group tables and per-group generated blocks (plan 1.8, c2-a7).

Block markers follow the T58B fixture (the parser contract): `<!-- msm:begin group=<g> sha256=<hex> -->` ...
`<!-- msm:end group=<g> -->`. Expectations come from tests/fixtures/synthetic/dataset.json (c2-a2).
"""

import json
from pathlib import Path

import pytest

from msm_inventory.parsers import ParseError, server_groups

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
LEGACY = (FIX / "Server-Groups.md").read_text(encoding="utf-8")
GENERATED = (FIX / "Server-Groups.generated.md").read_text(encoding="utf-8")
GROUPS = sorted(DATASET["groups"], key=lambda g: g["sort_order"])
HOSTS = {h["name"]: h for h in DATASET["hosts"]}
DOC_PATH = "Projects/Server-Groups"


def _user(host: dict) -> str:
    return next((v for k, v in host["ssh_options"] if k == "User"), "-")


def _with_note(value: str, cells: dict, column: str) -> str:
    """P2-D5: the vault cell = the value, then the note suffix kept in vault_row.cells[column]."""
    return f"{value} {cells[column]}" if column in cells else value


def _expected_rows(group: dict) -> list[dict]:
    members = sorted(
        (h for h in DATASET["hosts"] if h["group"] == group["name"]),
        key=lambda h: h["vault_row"]["sort_order"],
    )
    return [
        {
            **h["vault_row"]["cells"],
            "Host": h["name"],
            "IP": _with_note(h["ip"], h["vault_row"]["cells"], "IP"),
            "User": _with_note(_user(h), h["vault_row"]["cells"], "User"),
        }
        for h in members
    ]


@pytest.mark.parametrize("text", [LEGACY, GENERATED], ids=["legacy", "generated"])
def test_both_forms_parse_to_the_dataset_rows(text):
    doc = server_groups.parse(text)
    assert [g.heading for g in doc.groups] == [g["vault"]["heading"] for g in GROUPS]
    for got, want in zip(doc.groups, GROUPS, strict=True):
        assert got.intro == want["vault"]["intro"]
        assert got.columns == want["vault"]["columns"]
        assert [r.cells for r in got.rows] == _expected_rows(want)
        assert [list(r.cells) for r in got.rows] == [want["vault"]["columns"]] * len(got.rows)


def test_both_forms_give_identical_rows_title_intro_and_other_sections():
    legacy, generated = server_groups.parse(LEGACY), server_groups.parse(GENERATED)
    assert [[r.cells for r in g.rows] for g in legacy.groups] == [
        [r.cells for r in g.rows] for g in generated.groups
    ]
    for doc in (legacy, generated):
        assert doc.title == DATASET["vault"]["title"]
        assert doc.intro == DATASET["vault"]["intro"]
        assert [s.lines for s in doc.other_sections] == [DATASET["vault"]["notes"]]


def test_forms_and_block_hashes_are_reported():
    legacy, generated = server_groups.parse(LEGACY), server_groups.parse(GENERATED)
    assert all(g.block is None for g in legacy.groups)
    assert [g.block.group for g in generated.groups] == [g["name"] for g in GROUPS]
    assert all(g.block.ok for g in generated.groups)
    assert all(g.block.sha256 == g.block.actual_sha256 for g in generated.groups)


def test_edited_block_body_is_reported_as_a_hash_mismatch():
    text = GENERATED.replace("| control node, active |", "| control node, retired |", 1)
    doc = server_groups.parse(text)
    cluster = doc.groups[0]
    assert cluster.block.ok is False and cluster.block.sha256 != cluster.block.actual_sha256
    assert all(g.block.ok for g in doc.groups[1:])
    assert cluster.rows[0].cells["Role/Status"] == "control node, retired"


def test_host_anchors_become_doc_links():
    doc = server_groups.parse(LEGACY)
    anchors = [a.host for a in doc.anchors]
    assert anchors == [h for g in GROUPS for h in (r["Host"] for r in _expected_rows(g))]
    links = server_groups.doc_links(doc, DOC_PATH)
    for host in DATASET["hosts"]:
        for link in host["doc_links"]:
            assert link in links[host["name"]]
    generated = server_groups.parse(GENERATED).anchors
    assert [(a.host, a.heading) for a in generated] == [(a.host, a.heading) for a in doc.anchors]
    assert [a.line_no for a in doc.anchors] == [LEGACY.split("\n").index(a.heading) + 1 for a in doc.anchors]


# T23-FFIX-3: real host headings read `### <host> (<free text>)`; other level-3 headings are not anchors.
ALPHA_REAL = "### mr-alpha-server (control node, see notes)\n"
REAL_FORM = LEGACY.replace("### mr-alpha-server\n", ALPHA_REAL).replace(
    "### mr-gamma-nas\n",
    "### mr-gamma-nas\n\n### Maintenance window\n\n### mr-gamma-nas-old (retired)\n\n"
    "### mr-gamma-nas(no space)\n\n### mr-gamma-nas extra words\n\n### mr-alpha (an alias, not a row host)\n",
)


def test_host_headings_with_free_text_in_parentheses_are_anchors():
    doc = server_groups.parse(REAL_FORM)
    alpha = [a for a in doc.anchors if a.host == "mr-alpha-server"]
    assert [a.heading for a in alpha] == ["### mr-alpha-server (control node, see notes)"]
    assert server_groups.doc_links(doc, DOC_PATH)["mr-alpha-server"] == [
        {
            "kind": "vault",
            "target": f"{DOC_PATH}#mr-alpha-server (control node, see notes)",
            "title": "mr-alpha-server (control node, see notes)",
        }
    ]


def test_level_three_headings_that_do_not_name_a_row_host_are_ignored():
    doc = server_groups.parse(REAL_FORM)
    assert [a.host for a in doc.anchors] == [a.host for a in server_groups.parse(LEGACY).anchors]
    assert [a.heading for a in doc.anchors if a.host == "mr-gamma-nas"] == ["### mr-gamma-nas"]
    assert server_groups.doc_links(doc, DOC_PATH)["mr-gamma-nas"] == [
        {"kind": "vault", "target": f"{DOC_PATH}#mr-gamma-nas", "title": "mr-gamma-nas"}
    ]


def test_escaped_pipes_and_backslashes_round_trip_in_cells():
    text = LEGACY.replace("| control node, active |", "| a \\| b \\\\ c |", 1)
    row = server_groups.parse(text).groups[0].rows[0]
    assert row.cells["Role/Status"] == "a | b \\ c"


# ---------------------------------------------------------------- fail closed: markers


def _drop_line(text: str, needle: str) -> str:
    lines = text.split("\n")
    i = next(i for i, line in enumerate(lines) if line.startswith(needle))
    return "\n".join(lines[:i] + lines[i + 1 :])


def _line_no(text: str, needle: str) -> int:
    return next(i for i, line in enumerate(text.split("\n"), 1) if line.startswith(needle))


def test_missing_end_marker_fails_closed():
    text = _drop_line(GENERATED, "<!-- msm:end group=compute")
    with pytest.raises(ParseError) as exc:
        server_groups.parse(text)
    assert exc.value.line_no == _line_no(text, "<!-- msm:begin group=compute")


def test_missing_begin_marker_fails_closed():
    text = _drop_line(GENERATED, "<!-- msm:begin group=compute")
    with pytest.raises(ParseError) as exc:
        server_groups.parse(text)
    assert exc.value.line_no == _line_no(text, "<!-- msm:end group=compute")


def test_duplicate_group_block_fails_closed():
    lines = GENERATED.split("\n")
    b, e = (
        _line_no(GENERATED, "<!-- msm:begin group=lab") - 1,
        _line_no(GENERATED, "<!-- msm:end group=lab") - 1,
    )
    block = lines[b : e + 1]
    spare = _line_no(GENERATED, "## spare") - 1
    text = "\n".join(lines[:spare] + ["## lab again", ""] + block + [""] + lines[spare:])
    with pytest.raises(ParseError) as exc:
        server_groups.parse(text)
    assert exc.value.line_no == _line_no(text, "## lab again") + 2


def test_misordered_markers_fail_closed():
    lines = GENERATED.split("\n")
    b = _line_no(GENERATED, "<!-- msm:begin group=media") - 1
    e = _line_no(GENERATED, "<!-- msm:end group=media") - 1
    lines[b], lines[e] = lines[e], lines[b]
    text = "\n".join(lines)
    with pytest.raises(ParseError) as exc:
        server_groups.parse(text)
    assert exc.value.line_no == b + 1


def test_nested_begin_fails_closed():
    text = GENERATED.replace(
        "| mr-beta-server |", "<!-- msm:begin group=x sha256=" + "0" * 64 + " -->\n| mr-beta-server |", 1
    )
    with pytest.raises(ParseError):
        server_groups.parse(text)


def test_foreign_group_end_marker_fails_closed():
    text = GENERATED.replace("<!-- msm:end group=cluster -->", "<!-- msm:end group=compute -->", 1)
    with pytest.raises(ParseError) as exc:
        server_groups.parse(text)
    assert exc.value.line_no == _line_no(GENERATED, "<!-- msm:end group=cluster")


def test_block_outside_a_group_section_fails_closed():
    lines = GENERATED.split("\n")
    b, e = (
        _line_no(GENERATED, "<!-- msm:begin group=lab") - 1,
        _line_no(GENERATED, "<!-- msm:end group=lab") - 1,
    )
    block = lines[b : e + 1]
    text = "\n".join(lines[:b] + lines[e + 1 :]).replace(
        "# Server Groups\n", "# Server Groups\n" + "\n".join(block) + "\n", 1
    )
    with pytest.raises(ParseError):
        server_groups.parse(text)


@pytest.mark.parametrize(
    "bad",
    [
        "<!-- msm:begin group=cluster sha256=abc -->",  # short hash
        "<!-- msm:begin group=Cluster sha256=" + "0" * 64 + " -->",  # bad group name
        "<!-- msm:begin group=cluster -->",  # no hash
        "<!-- msm:begin  group=cluster sha256=" + "0" * 64 + " -->",  # not the exact marker form
    ],
)
def test_malformed_begin_marker_fails_closed(bad):
    lines = GENERATED.split("\n")
    i = _line_no(GENERATED, "<!-- msm:begin group=cluster") - 1
    lines[i] = bad
    with pytest.raises(ParseError) as exc:
        server_groups.parse("\n".join(lines))
    assert exc.value.line_no == i + 1


def test_a_legacy_table_next_to_a_block_in_one_section_fails_closed():
    table = "| Host | IP | User | Access | Role/Status |\n|---|---|---|---|---|\n"
    text = GENERATED.replace("Example lab hosts.\n", "Example lab hosts.\n\n" + table, 1)
    with pytest.raises(ParseError):
        server_groups.parse(text)


# ---------------------------------------------------------------- fail closed: tables


@pytest.mark.parametrize(
    ("old", "new"),
    [
        (
            "| mr-gamma-nas | 192.0.2.30 | nasuser | ssh key | storage, not a K8s node |",
            "| mr-gamma-nas | 192.0.2.30 |",
        ),
        (
            "| mr-gamma-nas | 192.0.2.30 | nasuser | ssh key | storage, not a K8s node |",
            "mr-gamma-nas | 192.0.2.30",
        ),
        ("|---|---|---|---|---|\n| mr-alpha-server", "| mr-alpha-server"),  # no separator row
        ("| mr-gamma-nas | 192.0.2.30 |", "| Bad Host | 192.0.2.30 |"),  # Host cell not a host name
        ("| mr-gamma-nas | 192.0.2.30 |", "| mr-alpha-server | 192.0.2.30 |"),  # duplicate host row
    ],
)
def test_bad_table_rows_fail_closed(old, new):
    assert old in LEGACY
    text = LEGACY.replace(old, new, 1)
    with pytest.raises(ParseError):
        server_groups.parse(text)


def test_parse_error_never_echoes_the_value():
    planted = "zz-planted-vault-value"
    with pytest.raises(ParseError) as exc:
        server_groups.parse(
            LEGACY.replace("| mr-gamma-nas | 192.0.2.30 |", f"| {planted} x | 192.0.2.30 |", 1)
        )
    assert planted not in str(exc.value)


# ------------------------------ B4B5 rework (r5 tolerant header, indented tables)

CLUSTER_HEADER = "| Host | IP | User | Access | Role/Status |"


def _cluster(parsed):
    return next(s for s in parsed.groups if s.heading == "## cluster")


@pytest.mark.parametrize(
    "header",
    [
        "| Host            | IP | User | Access | Role/Status |",
        "|Host | IP | User | Access | Role/Status |",
        "|  Host| IP | User | Access | Role/Status |",
    ],
)
def test_a_padded_host_header_is_still_a_host_table(header):
    text = LEGACY.replace(CLUSTER_HEADER, header, 1)
    parsed = server_groups.parse(text)
    expected = server_groups.parse(LEGACY)
    assert [r.cells for r in _cluster(parsed).rows] == [r.cells for r in _cluster(expected).rows]
    assert "## cluster" not in [s.heading for s in parsed.other_sections]


def test_an_indented_table_in_a_section_fails_closed():
    lines = LEGACY.split("\n")
    start = lines.index(CLUSTER_HEADER)
    lines[start] = " " + lines[start]
    with pytest.raises(ParseError) as exc:
        server_groups.parse("\n".join(lines))
    assert exc.value.line_no == start + 1
