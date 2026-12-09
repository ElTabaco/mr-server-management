"""P2-D5: the Server-Groups notes are lossless (real data is the contract).

The real vault IP and User cells carry free-text notes after the value: `<ip> (<ifname>)`,
`<ip> (<ifname> Wi-Fi, DHCP, hostname `x`)`, `<ip> (...) = <text>`, `<user> (<note>)`, `- (<note>)`.
The import
keeps the verbatim suffix (the text after the first space) in vault_row.cells['IP' / 'User']; the generator
renders `<db value> <note>` (`-` for a missing DB value), so parse -> build -> render -> re-parse gives the
legacy cells back for every row. Annotated vault IPs take part in the IP cross-check; the real Access form
`ADB key ...` gives the adb access row; a legacy table of a known group whose rows differ from the database is
refused unless overwrite (B12-F4).
"""

import copy
import json
import re
from pathlib import Path

import factories as f
import pytest
from test_api_core import make_client
from test_api_import import APP_ROLE
from test_api_import import _export as _api_export
from test_api_import import _import as _api_import
from test_builder_identity import _build, _host, _sources

from msm_inventory import builder, snapshot, vault_notes
from msm_inventory.generators import RenderError
from msm_inventory.generators.server_groups import HandEditError, convert_legacy, render_server_groups
from msm_inventory.parsers import server_groups as parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
LEGACY = (FIX / "Server-Groups.md").read_text(encoding="utf-8")
GENERATED = (FIX / "Server-Groups.generated.md").read_text(encoding="utf-8")
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))

ZETA_ACCESS = "ADB key `/opt/example/adb/example-key`, port 5555 (example)"


def _cells(text: str) -> dict:
    return {r.host: r.cells for g in parser.parse(text).groups for r in g.rows}


def _full_build() -> dict:
    doc, _report = builder.build(_sources())
    return doc


# ---------------------------------------------------------------- the fixture holds every real form


REAL_FORMS = {
    "IP (ifname)": (r"^\| [a-z0-9-]+ \| 192\.0\.2\.\d+ \([a-z0-9]+\) \|", re.M),
    "IP (ifname Wi-Fi, DHCP, hostname `x`)": (
        r"^\| [a-z0-9-]+ \| 192\.0\.2\.\d+ \([a-z0-9]+ Wi-Fi, DHCP, hostname `[a-z-]+`\) \|",
        re.M,
    ),
    "IP (DHCP, hostname `x`)": (r"^\| [a-z0-9-]+ \| 192\.0\.2\.\d+ \(DHCP, hostname `[a-z-]+`\) \|", re.M),
    "IP (...) = trailing text": (r"^\| [a-z0-9-]+ \| 192\.0\.2\.\d+ \([^)]*\) = [^|]+ \|", re.M),
    "User (note)": (r"^\| [a-z0-9-]+ \| [^|]+ \| [a-z]+ \([^)]+\) \|", re.M),
    "User - (note)": (r"^\| [a-z0-9-]+ \| [^|]+ \| - \([^)]+\) \|", re.M),
    "Access ADB key": (r"^\| [a-z0-9-]+ \| [^|]+ \| [^|]+ \| ADB key `[^`]+`, port 5555 ", re.M),
}


@pytest.mark.parametrize("form", sorted(REAL_FORMS))
def test_the_legacy_fixture_holds_every_real_form(form):
    rx, flags = REAL_FORMS[form]
    assert re.search(rx, LEGACY, flags), form


# ---------------------------------------------------------------- import keeps the note suffix


def test_the_import_keeps_the_verbatim_note_suffix_of_ip_and_user_cells():
    doc = _full_build()
    cells = {h["name"]: h["vault_row"]["cells"] for h in doc["hosts"] if h["vault_row"]}
    assert cells["mr-delta-server"]["IP"] == "(DHCP, hostname `delta-box`)"
    assert cells["mr-delta-server"]["User"] == "(example administrators)"
    assert cells["mr-epsilon-device"]["IP"] == "(wlx1 Wi-Fi, DHCP, hostname `epsilon-box`)"
    assert cells["mr-zeta-device"]["IP"] == "(eth0)"
    assert cells["mr-zeta-device"]["User"] == "(ADB, no user)"
    assert cells["mr-eta-device"]["IP"] == "(wlan7, hostname `eta-box`) = eta-box, lab container host"
    # a plain cell stores nothing: the value itself is derived (interface / ssh option)
    assert "IP" not in cells["mr-alpha-server"] and "User" not in cells["mr-alpha-server"]
    assert "Host" not in cells["mr-delta-server"]
    # the values themselves stay derived facts
    assert _host(doc, "mr-eta-device")["interfaces"][0]["ip"] == "192.0.2.50"


def test_the_built_snapshot_equals_the_expected_golden():
    assert _full_build() == EXPECTED


def test_the_snapshot_with_notes_is_accepted_by_the_validator():
    """The API validates every import body with snapshot.validate (unchanged since v0.1.0): extra
    vault_row.cells keys such as IP/User are markdown cells like any other column."""
    doc = _full_build()
    assert list(snapshot.validate(doc)) == []
    assert list(snapshot.validate(EXPECTED)) == []


@pytest.fixture
def api(fresh_db):
    """A client as msm_app (production grants) on a migrated, empty database."""
    with f.migrated(fresh_db):
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client
        finally:
            client.app.state.db.close()


def test_the_notes_survive_the_api_import_and_export(api):
    """API import (msm_app grants) -> export -> render gives the converted legacy file byte for byte."""
    client = api
    r = _api_import(client, _full_build())
    assert r.status_code == 200, r.text
    exported = _api_export(client)
    zeta = _host(exported, "mr-zeta-device")["vault_row"]["cells"]
    assert (zeta["IP"], zeta["User"]) == ("(eth0)", "(ADB, no user)")
    assert render_server_groups(exported, LEGACY).text == GENERATED


def test_a_cell_that_is_no_value_and_note_is_a_build_error():
    sg = LEGACY.replace("| 192.0.2.41 (eth0) |", "| dhcp (eth0) |")
    with pytest.raises(builder.BuildError, match="vault IP cell") as info:
        _build(server_groups=sg)
    assert "dhcp" not in str(info.value)


# ---------------------------------------------------------------- round trip


@pytest.mark.parametrize(
    "cell",
    ["192.0.2.1", "192.0.2.1 (eth0)", "- (ADB, no user)", "svcuser  (two spaces kept)", "x (a) = b | c"],
)
def test_split_then_join_gives_the_cell_back(cell):
    assert vault_notes.join_cell(*vault_notes.split_cell(cell)) == cell


def test_an_empty_or_dash_cell_has_neither_value_nor_note():
    assert (
        vault_notes.split_cell("-")
        == vault_notes.split_cell("")
        == vault_notes.split_cell(None)
        == (None, None)
    )
    assert vault_notes.join_cell(None, None) is None
    assert vault_notes.join_cell(None, "(note)") == "- (note)"


def test_parse_build_render_reparse_gives_the_legacy_cells_for_every_row():
    doc = _full_build()
    text = render_server_groups(doc, LEGACY).text
    legacy = _cells(LEGACY)
    assert _cells(text) == legacy
    assert len(legacy) == 7
    assert text == convert_legacy(LEGACY) == GENERATED


def test_the_round_trip_is_a_fixed_point_on_the_generated_file():
    doc = _full_build()
    assert render_server_groups(doc, GENERATED).text == GENERATED


def test_a_note_renders_after_the_current_db_value_and_after_a_dash_without_one():
    snap = copy.deepcopy(EXPECTED)
    eta = _host(snap, "mr-eta-device")
    eta["interfaces"][0]["ip"] = "192.0.2.59"
    delta = _host(snap, "mr-delta-server")
    delta["ssh_options"] = [o for o in delta["ssh_options"] if o[0] != "User"]
    rows = _cells(render_server_groups(snap, GENERATED, overwrite=True).text)
    eta_ip = "192.0.2.59 (wlan7, hostname `eta-box`) = eta-box, lab container host"
    assert rows["mr-eta-device"]["IP"] == eta_ip
    assert rows["mr-delta-server"]["User"] == "- (example administrators)"
    assert rows["mr-zeta-device"]["User"] == "- (ADB, no user)"


# ---------------------------------------------------------------- IP cross-check


def test_an_annotated_vault_ip_takes_part_in_the_ip_cross_check():
    sg = LEGACY.replace("| 192.0.2.40 (wlx1 Wi-Fi,", "| 192.0.2.49 (wlx1 Wi-Fi,")
    doc, report = _build(server_groups=sg)
    conflict = next(c for c in report.conflicts if c.field == "hosts.mr-epsilon-device.ip")
    assert conflict.sources["server_groups"] == "192.0.2.49"
    assert conflict.chosen == "192.0.2.40"


def test_an_annotated_vault_ip_identifies_its_host_when_no_other_source_has_it():
    doc, report = _build(lock_registry="", ssh_config="", ssh_sudo="", llm_registry="")
    eta = _host(doc, "mr-eta-device")
    assert eta["interfaces"][0]["ip"] == "192.0.2.50"
    assert eta["interfaces"][0]["sources"]["ip"]["ref"] == "import:server_groups"
    assert report.conflicts == []


# ---------------------------------------------------------------- adb access (real form)


def test_the_real_adb_key_access_form_gives_the_adb_row():
    doc = _full_build()
    zeta = _host(doc, "mr-zeta-device")
    assert zeta["vault_row"]["cells"]["Access"] == ZETA_ACCESS
    assert zeta["access"] == [
        {
            "protocol": "adb",
            "port": 5555,
            "credential_ref": None,
            "sudo_secret_ref": None,
            "password_login": False,
        }
    ]


@pytest.mark.parametrize(
    ("access", "adb"),
    [
        ("adb", True),
        ("adb, key", True),
        ("ADB key `/opt/example/adb/example-key`, port 5555", True),
        ("ADB", True),
        ("ssh key, adb fallback", False),
        ("adbkey file", False),
        ("password", False),
    ],
)
def test_the_adb_row_follows_the_first_word_of_the_access_cell(access, adb):
    sg = LEGACY.replace(f"| {ZETA_ACCESS} |", f"| {access} |")
    doc, _ = _build(server_groups=sg)
    protocols = [a["protocol"] for a in _host(doc, "mr-zeta-device")["access"]]
    assert ("adb" in protocols) is adb


# ---------------------------------------------------------------- B12-F4


def test_a_legacy_table_that_differs_from_the_db_rows_is_refused():
    snap = copy.deepcopy(EXPECTED)
    _host(snap, "mr-epsilon-device")["vault_row"]["cells"]["IP"] = "(wlan9)"
    with pytest.raises(HandEditError, match="media") as info:
        render_server_groups(snap, LEGACY)
    assert "wlan9" not in str(info.value)


def test_overwrite_renders_a_differing_legacy_table_from_the_db():
    snap = copy.deepcopy(EXPECTED)
    _host(snap, "mr-epsilon-device")["vault_row"]["cells"]["IP"] = "(wlan9)"
    text = render_server_groups(snap, LEGACY, overwrite=True).text
    assert _cells(text)["mr-epsilon-device"]["IP"] == "192.0.2.40 (wlan9)"


def test_a_lossy_db_row_is_refused_against_the_legacy_table():
    """The G12 case: a DB imported without the notes must not silently drop them from the vault file."""
    snap = copy.deepcopy(EXPECTED)
    for h in snap["hosts"]:
        if h["vault_row"]:
            h["vault_row"]["cells"] = {
                k: v for k, v in h["vault_row"]["cells"].items() if k not in ("IP", "User")
            }
    with pytest.raises(HandEditError):
        render_server_groups(snap, LEGACY)


def test_a_block_whose_markers_were_removed_is_refused_when_it_differs():
    """B12-F4 (B11:g2): a block without its two marker lines re-parses as a legacy table."""
    marker = re.compile(r"<!-- msm:(begin|end) group=cluster( sha256=\w+)? -->")
    lines = [line for line in GENERATED.split("\n") if not marker.fullmatch(line)]
    text = "\n".join(lines).replace("| control node, active |", "| control node, retired |")
    with pytest.raises(HandEditError, match="cluster"):
        render_server_groups(EXPECTED, text)
    assert render_server_groups(EXPECTED, text, overwrite=True).text == GENERATED


def test_a_legacy_table_equal_to_the_db_rows_is_converted_in_place():
    assert render_server_groups(EXPECTED, LEGACY).text == GENERATED


def test_a_legacy_table_of_an_unknown_group_is_left_alone():
    snap = copy.deepcopy(EXPECTED)
    snap["groups"] = [g for g in snap["groups"] if g["name"] != "spare"]
    result = render_server_groups(snap, LEGACY)
    assert result.unmanaged == ["spare"]


def test_a_render_refusal_never_names_a_value():
    snap = copy.deepcopy(EXPECTED)
    _host(snap, "mr-zeta-device")["vault_row"]["cells"]["Role/Status"] = "media stick, moved"
    with pytest.raises(RenderError) as info:
        render_server_groups(snap, LEGACY)
    assert "moved" not in str(info.value) and "192.0.2" not in str(info.value)


# ---------------------------------------------------------------- P2-D5 review R1: blank notes


@pytest.mark.parametrize("column", ["IP", "User"])
@pytest.mark.parametrize("note", ["", " ", "(wlan9) ", "(wlan9)\t", "\u00a0"])
@pytest.mark.parametrize("overwrite", [False, True])
def test_a_blank_note_or_one_ending_in_whitespace_is_a_named_render_error(column, note, overwrite):
    """R1: such a note cannot survive the markdown cell (the parser strips the cell), so it is refused with
    its own reason - before: the generic 'output re-parses to a different table' - and never as a hand edit
    (--overwrite-hand-edits cannot write it either)."""
    snap = copy.deepcopy(EXPECTED)
    _host(snap, "mr-epsilon-device")["vault_row"]["cells"][column] = note
    with pytest.raises(RenderError, match=rf"^group media: a vault {column} note must not be blank") as info:
        render_server_groups(snap, GENERATED, overwrite=overwrite)
    assert not isinstance(info.value, HandEditError)
    assert "wlan9" not in str(info.value) and "epsilon" not in str(info.value)


def test_a_note_with_leading_whitespace_still_round_trips():
    snap = copy.deepcopy(EXPECTED)
    _host(snap, "mr-epsilon-device")["vault_row"]["cells"]["IP"] = " (wlan9)"
    text = render_server_groups(snap, GENERATED, overwrite=True).text
    assert _cells(text)["mr-epsilon-device"]["IP"] == "192.0.2.40  (wlan9)"
