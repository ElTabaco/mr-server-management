"""P2-D8 rework (review findings of PR #9): R1 - adb-survey.sh prints the eMMC only with a valid type (SD /
MMC) or size (digits), and the ingest skips an mmc type other than SD / MMC and a disk without a size and a
kind, with a counted reason; R2 - the A9 replacement of a notes-only disk list happens only when every notes
disk gets a measured disk WITH a size, else it is one conflict (unless --prefer survey); R7 - an lsblk
document that the ingest cannot read (longer than MAX_LINE, \\xNN escapes) falls back to sysfs; R8 - ZFS
volumes, Ceph/DRBD devices, pmem, null_blk and iSCSI LUNs are no physical disk. Synthetic values only."""

import json

import pytest
from test_survey_p2d8 import MEASURED, NOTES, SRC, _facts, _l, _lsblk, _notes_list, _parse, _stored, _sysfs
from test_survey_scripts_p2d7 import _survey
from test_survey_scripts_p2d7_rework import _adb
from test_survey_scripts_p2d8 import (
    EXPECTED,
    HOST,
    LSBLK_241,
    MMC_DEV,
    _by_name,
    _dev,
    _disks,
    _run,
    _sys_tree,
)

from msm_inventory.ingest import survey

ADB_HOST = "mr-eta-device"
ERROR_TEXT = "/system/bin/sh: cat: /sys/block/mmcblk0/device/type: No such file or directory"

# ---------------------------------------------------------------- R1: adb-survey.sh


def _adb_disks(tmp_path, env: dict) -> tuple[list[dict], survey.Survey]:
    _facts_, lines, _calls = _adb(tmp_path, env)
    disk_lines = [d["facts"] for d in lines if d["kind"] == "disk"]
    return disk_lines, survey.parse("".join(json.dumps(d) + "\n" for d in lines), ADB_HOST)


def test_r1_error_text_on_stdout_gives_no_disk_line(tmp_path):
    """adbd without the v2 shell protocol prints the error of `cat` on stdout and exits 0."""
    disk_lines, parsed = _adb_disks(tmp_path, {"FAKE_ADB_STDOUT_ERRORS": "1"})
    assert disk_lines == [] and parsed.facts["disks"] == []


@pytest.mark.parametrize("bad_type", ["SDIO", "mmc card", ERROR_TEXT, ""])
def test_r1_a_type_other_than_sd_or_mmc_is_not_printed_but_the_size_is(tmp_path, bad_type):
    disk_lines, parsed = _adb_disks(tmp_path, {"FAKE_ADB_EMMC_TYPE": bad_type})
    assert [d["mmc_type"] for d in disk_lines] == [None]
    assert parsed.facts["disks"] == [
        {
            "name": "mmcblk0",
            "size_bytes": 30_777_344 * 512,
            "kind": "unknown",
            "transport": "mmc",
            "rotational": False,
        }
    ]


@pytest.mark.parametrize("bad_size", ["0", "-5", "12 MB", ERROR_TEXT, ""])
def test_r1_a_size_that_is_no_positive_number_is_not_printed_but_the_type_is(tmp_path, bad_size):
    disk_lines, parsed = _adb_disks(tmp_path, {"FAKE_ADB_EMMC_SIZE": bad_size})
    assert [(d["size_sectors"], d["mmc_type"]) for d in disk_lines] == [(None, "MMC")]
    assert parsed.facts["disks"] == [
        {"name": "mmcblk0", "kind": "emmc", "transport": "mmc", "rotational": False}
    ]


def test_r1_neither_a_valid_type_nor_a_valid_size_gives_no_disk_line(tmp_path):
    disk_lines, _parsed = _adb_disks(tmp_path, {"FAKE_ADB_EMMC_TYPE": "x", "FAKE_ADB_EMMC_SIZE": "y"})
    assert disk_lines == []


# ---------------------------------------------------------------- R1: the ingest (old scripts, hand files)


def test_r1_the_phantom_disk_of_an_old_script_is_skipped_and_counted():
    parsed = _parse(_sysfs("mmcblk0", None, 0, "mmc", None, mmc_type=ERROR_TEXT))
    assert parsed.facts["disks"] == []
    assert parsed.other == {"invalid-mmc-type": 1, "unreadable-disk": 1}
    assert parsed.skipped == [(2, "unreadable-disk")]
    assert "No such file" not in repr(parsed)


@pytest.mark.parametrize("mmc_type", ["SDIO", "garbage", ERROR_TEXT])
def test_r1_an_mmc_type_other_than_sd_or_mmc_is_dropped_and_counted(mmc_type):
    parsed = _parse(_sysfs("mmcblk0", 62_333_952, 0, "mmc", None, mmc_type=mmc_type))
    assert parsed.facts["disks"] == [
        {
            "name": "mmcblk0",
            "size_bytes": 62_333_952 * 512,
            "kind": "unknown",
            "transport": "mmc",
            "rotational": False,
        }
    ]
    assert parsed.other == {"invalid-mmc-type": 1}


@pytest.mark.parametrize(
    ("mmc_type", "kind"), [("SD", "sd"), ("MMC", "emmc"), ("mmc", "emmc"), (" SD ", "sd")]
)
def test_r1_sd_and_mmc_stay_valid(mmc_type, kind):
    parsed = _parse(_sysfs("mmcblk0", 62_333_952, 0, "mmc", None, mmc_type=mmc_type))
    assert parsed.facts["disks"][0]["kind"] == kind and parsed.other == {}


def test_r1_an_lsblk_mmc_types_entry_is_validated_the_same_way():
    doc = {"blockdevices": [{"name": "mmcblk0", "type": "disk", "size": None, "rota": False, "rm": False}]}
    parsed = _parse(_l("lsblk", {**doc, "mmc_types": {"mmcblk0": ERROR_TEXT}}))
    assert parsed.facts["disks"] == [] and parsed.other == {"invalid-mmc-type": 1, "unreadable-disk": 1}


def test_r1_any_disk_without_a_size_and_a_kind_is_skipped():
    parsed = _parse(_lsblk("sda", None, None, None, None))
    assert parsed.facts["disks"] == [] and parsed.skipped == [(2, "unreadable-disk")]


def test_r1_a_sizeless_disk_with_a_kind_is_still_kept():
    parsed = _parse(_sysfs("sda", 0, 1, "sata", None))
    assert parsed.facts["disks"] == [{"name": "sda", "kind": "hdd", "transport": "sata", "rotational": True}]


# ---------------------------------------------------------------- R2: A9 only with measured sizes


def _notes(*disks):
    return [
        {**d, "ord": i, "attributes": {}, "sources": dict.fromkeys(d, NOTES)} for i, d in enumerate(disks)
    ]


EMMC_NOTES = {"size_bytes": 16 * 10**9, "kind": "emmc"}
EMMC_SIZELESS = {"name": "mmcblk0", "kind": "emmc", "transport": "mmc", "rotational": False}


def test_r2_a_measured_disk_without_a_size_does_not_replace_a_notes_disk():
    plan = survey.plan(_stored(_notes(EMMC_NOTES)), _facts([EMMC_SIZELESS]), SRC, False)
    assert "disks" not in plan.body
    assert plan.conflicts == [("disks", [EMMC_NOTES], "notes", [EMMC_SIZELESS])]
    assert not [c for c in plan.changes if c[0].startswith("disks")]


def test_r2_fewer_measured_disks_than_notes_disks_is_a_conflict():
    plan = survey.plan(_stored(_notes_list()), _facts(MEASURED[:2]), SRC, False)
    assert "disks" not in plan.body
    assert [(c[0], c[2], len(c[1]), len(c[3])) for c in plan.conflicts] == [("disks", "notes", 3, 2)]


def test_r2_a_skipped_flagged_disk_cannot_shrink_the_notes_list():
    """A disk skipped as flagged-disk is not measured: the notes list stays (one conflict)."""
    parsed = _parse(
        _lsblk("sda", 4_000_787_030_016, True, "sata", "EXAMPLE HDD 4T"),
        _lsblk("sdb", 4_000_787_030_016, True, "sata", "ghp_" + "A1b2C3d4E5" * 4),
        _lsblk("sdc", 500_107_862_016, True, "usb", "Example USB Bridge"),
    )
    plan = survey.plan(_stored(_notes_list()), parsed.facts, SRC, False)
    assert "disks" not in plan.body and [c[0] for c in plan.conflicts] == ["disks"]


def test_r2_prefer_survey_replaces_anyway():
    plan = survey.plan(_stored(_notes(EMMC_NOTES)), _facts([EMMC_SIZELESS]), SRC, True)
    assert plan.body["disks"] == [{**EMMC_SIZELESS, "sources": dict.fromkeys(EMMC_SIZELESS, SRC)}]
    assert plan.conflicts == [] and ("disks", [EMMC_NOTES], [EMMC_SIZELESS]) in plan.changes


def test_r2_a_sizeless_notes_disk_is_replaced_by_a_measured_size():
    measured = {**EMMC_SIZELESS, "size_bytes": 15_758_000_128}
    plan = survey.plan(_stored(_notes({"kind": "emmc"})), _facts([measured]), SRC, False)
    assert plan.conflicts == [] and plan.body["disks"][0]["size_bytes"] == 15_758_000_128


def test_r2_more_measured_disks_than_notes_disks_still_replace():
    plan = survey.plan(_stored(_notes_list()[:1]), _facts(MEASURED), SRC, False)
    assert [d["name"] for d in plan.body["disks"]] == ["sda", "sdb", "sdc"]


# ---------------------------------------------------------------- R7: an lsblk line the ingest cannot read


def test_r7_an_lsblk_document_with_hex_escapes_falls_back_to_sysfs(tmp_path):
    doc = LSBLK_241.replace('"EXAMPLE HDD 4T  "', '"EXAMPLE\\x20HDD 4T"')
    assert "\\x20" in doc
    lines, _facts_ = _run(tmp_path, tools={"lsblk": doc})
    assert "lsblk" not in [d["kind"] for d in lines]
    assert _by_name(_disks(lines)) == _by_name(EXPECTED)


def test_r7_an_lsblk_document_longer_than_a_survey_line_falls_back_to_sysfs(tmp_path):
    many = [
        {
            "name": f"sd{a}{b}",
            "type": "disk",
            "size": 1000204886016,
            "rota": True,
            "rm": False,
            "tran": "sas",
            "model": "Example Shelf Disk",
        }
        for a in "abcdefghijklm"
        for b in "abcdefghijklmnop"
    ]
    doc = '{\n   "blockdevices": [\n' + ",\n".join("      " + json.dumps(d) for d in many) + "\n   ]\n}"
    assert len(doc) > survey.MAX_LINE
    lines, _facts_ = _run(tmp_path, tools={"lsblk": doc})
    assert "lsblk" not in [d["kind"] for d in lines]
    assert _by_name(_disks(lines)) == _by_name(EXPECTED)


# ---------------------------------------------------------------- R8: more non-physical devices


@pytest.mark.parametrize("name", ["zd0", "zd16", "rbd0", "drbd1", "pmem0", "pmem0.1", "nullb0"])
def test_r8_zfs_ceph_drbd_pmem_and_null_devices_are_excluded(name):
    parsed = _parse(_lsblk(name, 10 * 10**9, False, None, None))
    assert parsed.facts["disks"] == [] and parsed.other == {"excluded-disk": 1}


def test_r8_an_iscsi_lun_is_excluded():
    parsed = _parse(_lsblk("sde", 10 * 10**9, False, "iscsi", "Example LUN"))
    assert parsed.facts["disks"] == [] and parsed.other == {"excluded-disk": 1}


ISCSI_DEV = "devices/platform/host3/session1/target3:0:0/3:0:0:0/block/sde"


def test_r8_the_sysfs_fallback_skips_them_too(tmp_path):
    root = tmp_path / "root"
    files = _sys_tree()
    virtual = ("zd0", "rbd0", "drbd1", "pmem0", "nullb0")
    for name in virtual:
        files[f"/sys/devices/virtual/block/{name}/size"] = "8\n"
    files[f"/sys/{ISCSI_DEV}/size"] = "20971520\n"
    files[f"/sys/{ISCSI_DEV}/queue/rotational"] = "0\n"
    files[f"/sys/{ISCSI_DEV}/removable"] = "0\n"
    for rel, body in files.items():
        path = root / rel.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    block = root / "sys" / "block"
    block.mkdir(parents=True)
    links = {
        **{n: f"../{_dev(n)}" for n in ("sda", "sdb", "nvme0n1", "mmcblk0")},
        "mmcblk0boot0": f"../{MMC_DEV}boot0",
        **{n: f"../devices/virtual/block/{n}" for n in virtual},
        "sde": f"../{ISCSI_DEV}",
    }
    for name, target in links.items():
        (block / name).symlink_to(target)
    lines, _facts_ = _survey(tmp_path, [HOST], files={}, hide=("lsblk",))
    printed = [d["facts"]["name"] for d in lines if d["kind"] == "disk"]
    assert not set(printed) & set(virtual)
    assert _by_name(_disks(lines)) == _by_name(
        EXPECTED
    )  # sde: printed with tran iscsi, excluded by the ingest
