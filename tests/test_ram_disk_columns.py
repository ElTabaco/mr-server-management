"""P2-D8 (A3): RAM and Disk are reserved DERIVED vault columns of Server-Groups.md - rendered from
hardware.memory_mb and the host's disks with the shared formatter (msm_inventory.sizes), never read from
vault_row.cells, enabled per group through its vault columns (after `User`). Without them the output is
byte-identical to 0.1.x. The builder never stores them; `inventory list hosts` shows RAM and DISK."""

import copy
import json
from pathlib import Path

import pytest

from msm_inventory import builder
from msm_inventory.commands import read
from msm_inventory.generators import RenderError
from msm_inventory.generators.server_groups import (
    SIZE_COLUMNS,
    LegacyTableDiffers,
    convert_legacy,
    render_server_groups,
)
from msm_inventory.parsers import server_groups as parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
LEGACY = (FIX / "Server-Groups.md").read_text(encoding="utf-8")
GENERATED = (FIX / "Server-Groups.generated.md").read_text(encoding="utf-8")
COLUMNS = ["Host", "IP", "User", "RAM", "Disk", "Access", "Role/Status"]
SRC = {"kind": "notes", "ref": "vault:Projects/Server-Groups.md#x:L1", "at": "2026-12-11T00:00:00Z"}


def _with_sizes() -> dict:
    snap = copy.deepcopy(EXPECTED)
    hosts = {h["name"]: h for h in snap["hosts"]}
    hosts["mr-gamma-nas"]["hardware"] = {"memory_mb": 9830, "attributes": {}, "sources": {"memory_mb": SRC}}
    hosts["mr-gamma-nas"]["disks"] = [
        {"size_bytes": 4 * 10**12, "kind": "hdd"},
        {"size_bytes": 4_000_787_030_016, "kind": "hdd"},
        {"size_bytes": 500 * 10**9, "kind": "ssd", "transport": "usb"},
    ]
    hosts["mr-alpha-server"]["hardware"] = {"memory_mb": 457, "attributes": {}, "sources": {"memory_mb": SRC}}
    hosts["mr-alpha-server"]["disks"] = [{"name": "nvme0n1", "kind": "nvme"}]  # size unknown
    # a stale hand value in the stored cells never shows: the columns are derived
    hosts["mr-alpha-server"]["vault_row"]["cells"] |= {"RAM": "64 GB", "Disk": "1 TB"}
    return snap


def _enable(snap: dict, group: str = "cluster") -> dict:
    next(g for g in snap["groups"] if g["name"] == group)["vault"]["columns"] = list(COLUMNS)
    return snap


def _table(text: str, group: str) -> dict:
    section = next(s for s in parser.parse(text).groups if s.block is not None and s.block.group == group)
    return {r.cells["Host"]: r.cells for r in section.rows}


def test_without_the_columns_the_output_is_byte_identical_to_0_1():
    snap = _with_sizes()
    assert render_server_groups(snap, LEGACY).text == GENERATED
    assert render_server_groups(snap, GENERATED).text == GENERATED


def test_enabled_columns_are_derived_from_memory_and_disks():
    text = render_server_groups(_enable(_with_sizes()), GENERATED).text
    rows = _table(text, "cluster")
    assert (rows["mr-gamma-nas"]["RAM"], rows["mr-gamma-nas"]["Disk"]) == ("9.6 GiB", "2x 4 TB + 500 GB")
    assert (rows["mr-alpha-server"]["RAM"], rows["mr-alpha-server"]["Disk"]) == ("457 MiB", "?")
    assert "| Host | IP | User | RAM | Disk | Access | Role/Status |" in text
    # only the cluster block changed; every other line is byte-identical
    changed = [a for a, b in zip(GENERATED.split("\n"), text.split("\n"), strict=False) if a != b]
    assert all(line.startswith(("|", "<!-- msm:begin group=cluster")) for line in changed)


def test_unknown_values_render_a_dash():
    snap = _enable(copy.deepcopy(EXPECTED), "compute")
    rows = _table(render_server_groups(snap, GENERATED).text, "compute")
    assert {r["RAM"] for r in rows.values()} == {"-"} and {r["Disk"] for r in rows.values()} == {"-"}


def test_the_enabled_output_is_a_fixed_point_and_reparses():
    snap = _enable(_with_sizes())
    once = render_server_groups(snap, GENERATED).text
    assert render_server_groups(snap, once).text == once


def test_a_legacy_table_with_stale_ram_cells_is_refused_and_overwrite_replaces_it():
    """B12-F4 still holds with derived columns: a legacy (marker-less) table whose RAM cell differs from the
    database refuses; equal cells are converted silently."""
    snap = _enable(_with_sizes())
    good = render_server_groups(snap, GENERATED).text
    legacy = "\n".join(line for line in good.split("\n") if not line.startswith("<!-- msm:"))
    assert render_server_groups(snap, legacy).text == good  # same cells: the table becomes the block
    stale = legacy.replace("| 9.6 GiB |", "| 8 GB |")
    with pytest.raises(LegacyTableDiffers):
        render_server_groups(snap, stale)
    assert render_server_groups(snap, stale, overwrite=True).text == good
    assert convert_legacy(stale).count("<!-- msm:begin") == good.count("<!-- msm:begin")


def test_the_builder_never_stores_ram_or_disk_cells():
    assert {"RAM", "Disk"} <= set(builder.DERIVED_VAULT_COLUMNS)
    text = render_server_groups(_enable(_with_sizes()), GENERATED).text
    sg = parser.parse(text)
    section = next(s for s in sg.groups if s.block is not None and s.block.group == "cluster")
    row = next(r for r in section.rows if r.cells["Host"] == "mr-gamma-nas")
    stored = builder.vault_cells(row.cells)
    assert "RAM" not in stored and "Disk" not in stored and stored["Access"] == row.cells["Access"]


# ---------------------------------------------------------------- CLI list hosts


def test_list_hosts_rows_carry_ram_and_disk():
    rows = {r["name"]: r for r in read._rows(_with_sizes(), "hosts", None)}
    assert list(rows["mr-gamma-nas"]) == ["name", "group", "state", "ip", "entity_type", "ram", "disk"]
    assert (rows["mr-gamma-nas"]["ram"], rows["mr-gamma-nas"]["disk"]) == ("9.6 GiB", "2x 4 TB + 500 GB")
    assert (rows["mr-beta-server"]["ram"], rows["mr-beta-server"]["disk"]) == (None, None)


def test_list_hosts_table_shows_ram_and_disk_columns():
    lines = read._table(read._rows(_with_sizes(), "hosts", None))
    assert lines[0].split() == ["NAME", "GROUP", "STATE", "IP", "ENTITY_TYPE", "RAM", "DISK"]
    gamma = next(line for line in lines if line.startswith("mr-gamma-nas"))
    assert gamma.endswith("9.6 GiB  2x 4 TB + 500 GB")
    beta = next(line for line in lines if line.startswith("mr-beta-server"))
    assert beta.split()[-2:] == ["-", "-"]


# ---------------------------------------------------------------- P2-D8 rework R4


def _bad_memory(snap: dict) -> dict:
    """A cache or hand-made document may carry a value the DB CHECKs (memory_mb > 0) would refuse."""
    next(h for h in snap["hosts"] if h["name"] == "mr-gamma-nas")["hardware"]["memory_mb"] = 0
    return snap


def test_r4_sizes_are_formatted_only_for_a_group_that_names_the_column():
    assert render_server_groups(_bad_memory(_with_sizes()), GENERATED).text == GENERATED


def test_r4_a_bad_size_value_is_a_render_error_naming_the_group():
    with pytest.raises(RenderError, match="group cluster: RAM") as exc:
        render_server_groups(_bad_memory(_enable(_with_sizes())), GENERATED)
    assert type(exc.value) is RenderError and "mr-gamma-nas" not in str(exc.value)


def test_r4_a_bad_disk_size_is_a_render_error_too():
    snap = _enable(_with_sizes())
    next(h for h in snap["hosts"] if h["name"] == "mr-gamma-nas")["disks"][0]["size_bytes"] = "4 TB"
    with pytest.raises(RenderError, match="group cluster: Disk"):
        render_server_groups(snap, GENERATED)


def test_r4_size_columns_is_the_reserved_set():
    assert set(SIZE_COLUMNS) == {"RAM", "Disk"} <= set(builder.DERIVED_VAULT_COLUMNS)
