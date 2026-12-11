"""P2-D8: the survey scripts print msm-survey/3 with disks - host-survey.sh: one `lsblk` line (the
`lsblk -J -b -d` document) or, on a PATH without lsblk, one `disk` line per /sys/block device (exclusions
applied); adb-survey.sh: storage lines of /data, /system and /cache (df -k, KiB) and the eMMC (sysfs sectors
and device/type). Both stay read-only (the static rule of tests/test_survey_scripts.py). Fake trees and tools
only; every value is synthetic."""

import json

from test_survey_scripts import ADB_SURVEY, HOST_SURVEY, violations
from test_survey_scripts_p2d7 import _survey
from test_survey_scripts_p2d7_rework import _adb

from msm_inventory.ingest import survey

HOST = "mr-omega-device"
SDA_DEV = "devices/pci0000:00/0000:00:17.0/ata1/host0/target0:0:0/0:0:0:0/block/sda"
SDB_DEV = "devices/pci0000:00/0000:00:14.0/usb2/2-1/2-1:1.0/host6/target6:0:0/6:0:0:0/block/sdb"
NVME_DEV = "devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0/nvme0n1"
MMC_DEV = "devices/platform/soc/fe340000.mmc/mmc_host/mmc0/mmc0:0001/block/mmcblk0"
SECTORS = {"sda": 7_814_037_168, "sdb": 976_773_168, "nvme0n1": 1_000_215_216, "mmcblk0": 62_333_952}

# util-linux 2.41 form (one key per line) of `lsblk -J -b -d -e 1,7 -o NAME,TYPE,SIZE,ROTA,RM,TRAN,MODEL`
LSBLK_241 = """{
   "blockdevices": [
      {
         "name": "sda",
         "type": "disk",
         "size": 4000787030016,
         "rota": true,
         "rm": false,
         "tran": "sata",
         "model": "EXAMPLE HDD 4T  "
      },{
         "name": "sdb",
         "type": "disk",
         "size": 500107862016,
         "rota": true,
         "rm": false,
         "tran": "usb",
         "model": "Example USB Bridge"
      },{
         "name": "nvme0n1",
         "type": "disk",
         "size": 512110190592,
         "rota": false,
         "rm": false,
         "tran": "nvme",
         "model": "Example NVMe 512"
      },{
         "name": "mmcblk0",
         "type": "disk",
         "size": 31914983424,
         "rota": false,
         "rm": false,
         "tran": "mmc",
         "model": null
      },{
         "name": "mmcblk0boot0",
         "type": "disk",
         "size": 4194304,
         "rota": false,
         "rm": false,
         "tran": "mmc",
         "model": null
      },{
         "name": "sr0",
         "type": "rom",
         "size": 1073741312,
         "rota": true,
         "rm": true,
         "tran": "sata",
         "model": "Example DVD"
      }
   ]
}"""
# util-linux 2.32 form: one device per line, string values
_OLD = [
    {
        "name": "sda",
        "type": "disk",
        "size": "4000787030016",
        "rota": "1",
        "rm": "0",
        "tran": "sata",
        "model": "EXAMPLE HDD 4T  ",
    },
    {
        "name": "nvme0n1",
        "type": "disk",
        "size": "512110190592",
        "rota": "0",
        "rm": "0",
        "tran": "nvme",
        "model": "Example NVMe 512",
    },
]
LSBLK_232 = '{\n   "blockdevices": [\n' + ",\n".join("      " + json.dumps(d) for d in _OLD) + "\n   ]\n}"


def _sys_tree() -> dict:
    """/sys/block entries (symlinks are made by _link) with their device attributes."""
    files = {}
    for name, model in (("sda", "EXAMPLE HDD 4T  "), ("sdb", "Example USB Bridge"), ("nvme0n1", None)):
        files[f"/sys/{_dev(name)}/size"] = f"{SECTORS[name]}\n"
        files[f"/sys/{_dev(name)}/queue/rotational"] = "0\n" if name == "nvme0n1" else "1\n"
        files[f"/sys/{_dev(name)}/removable"] = "0\n"
        if model:
            files[f"/sys/{_dev(name)}/device/model"] = model + "\n"
    files["/sys/devices/pci0000:00/0000:00:1d.0/0000:3d:00.0/nvme/nvme0/nvme0n1/device/model"] = (
        "Example NVMe 512\n"
    )
    files[f"/sys/{MMC_DEV}/size"] = f"{SECTORS['mmcblk0']}\n"
    files[f"/sys/{MMC_DEV}/queue/rotational"] = "0\n"
    files[f"/sys/{MMC_DEV}/removable"] = "0\n"
    files[f"/sys/{MMC_DEV}/device/type"] = "SD\n"
    files[f"/sys/{MMC_DEV}boot0/size"] = "8192\n"
    files["/sys/devices/virtual/block/loop0/size"] = "8\n"
    files["/sys/devices/virtual/block/zram0/size"] = "8\n"
    return files


def _dev(name: str) -> str:
    return {"sda": SDA_DEV, "sdb": SDB_DEV, "nvme0n1": NVME_DEV, "mmcblk0": MMC_DEV}[name]


def _run(tmp_path, tools=None, hide=()):
    """host-survey.sh over the fake /sys (symlinked /sys/block entries like a kernel's)."""
    root = tmp_path / "root"
    for rel, body in _sys_tree().items():
        path = root / rel.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(body, encoding="utf-8")
    block = root / "sys" / "block"
    block.mkdir(parents=True)
    links = {
        **{n: f"../{_dev(n)}" for n in ("sda", "sdb", "nvme0n1", "mmcblk0")},
        "mmcblk0boot0": f"../{MMC_DEV}boot0",
        "loop0": "../devices/virtual/block/loop0",
        "zram0": "../devices/virtual/block/zram0",
    }
    for name, target in links.items():
        (block / name).symlink_to(target)
    files = {}  # the tree exists already; _survey only adds files
    return _survey(tmp_path, [HOST], files=files, tools=tools, hide=hide)


def _disks(lines) -> list[dict]:
    parsed = survey.parse("".join(json.dumps(d) + "\n" for d in lines), lines[0]["host"])
    return parsed.facts["disks"]


EXPECTED = [
    {
        "name": "sda",
        "model": "EXAMPLE HDD 4T",
        "size_bytes": 4_000_787_030_016,
        "kind": "hdd",
        "transport": "sata",
        "rotational": True,
    },
    {
        "name": "sdb",
        "model": "Example USB Bridge",
        "size_bytes": 500_107_862_016,
        "kind": "hdd",
        "transport": "usb",
        "rotational": True,
    },
    {
        "name": "nvme0n1",
        "model": "Example NVMe 512",
        "size_bytes": 512_110_190_592,
        "kind": "nvme",
        "transport": "nvme",
        "rotational": False,
    },
    {"name": "mmcblk0", "size_bytes": 31_914_983_424, "kind": "sd", "transport": "mmc", "rotational": False},
]


def _by_name(disks):
    return sorted(disks, key=lambda d: d["name"])


def test_every_line_is_msm_survey_3(tmp_path):
    lines, _facts = _run(tmp_path, tools={"lsblk": LSBLK_241})
    assert {d["format"] for d in lines} == {"msm-survey/3"} == {survey.FORMAT}


def test_the_lsblk_document_is_one_line_and_becomes_the_disks(tmp_path):
    lines, facts = _run(tmp_path, tools={"lsblk": LSBLK_241})
    assert [d["kind"] for d in lines].count("lsblk") == 1 and "disk" not in [d["kind"] for d in lines]
    assert facts["lsblk"]["mmc_types"] == {"mmcblk0": "SD"}
    assert _by_name(_disks(lines)) == _by_name(EXPECTED)


def test_the_old_lsblk_form_gives_the_same_disks(tmp_path):
    lines, _facts = _run(tmp_path, tools={"lsblk": LSBLK_232})
    assert _by_name(_disks(lines)) == _by_name([d for d in EXPECTED if d["name"] in ("sda", "nvme0n1")])


def test_without_lsblk_the_sysfs_fallback_gives_the_same_disks(tmp_path):
    lines, _facts = _run(tmp_path, hide=("lsblk",))
    kinds = [d["kind"] for d in lines]
    assert "lsblk" not in kinds and kinds.count("disk") == 4  # loop0, zram0, mmcblk0boot0 never printed
    assert _by_name(_disks(lines)) == _by_name(EXPECTED)


def test_a_failing_lsblk_falls_back_to_sysfs(tmp_path):
    lines, _facts = _run(tmp_path, tools={"lsblk": ""})
    assert "lsblk" not in [d["kind"] for d in lines]
    assert _by_name(_disks(lines)) == _by_name(EXPECTED)


def test_no_block_devices_at_all_gives_no_disk_line(tmp_path):
    lines, _facts = _survey(tmp_path, [HOST], hide=("lsblk",))
    assert not {"disk", "lsblk"} & {d["kind"] for d in lines}


def test_the_scripts_stay_read_only_statically():
    for script in (HOST_SURVEY, ADB_SURVEY):
        assert violations(script.read_text(encoding="utf-8")) == []


# ---------------------------------------------------------------- adb


def test_adb_survey_reports_data_system_cache_and_the_emmc(tmp_path):
    _facts, lines, calls = _adb(tmp_path)
    assert {d["format"] for d in lines} == {"msm-survey/3"}
    storage = [d["facts"] for d in lines if d["kind"] == "storage"]
    assert storage == [
        {"mount": "/data", "fs": "ext4", "size_kb": 8_493_464},
        {"mount": "/", "fs": "ext4", "size_kb": 1_363_148},  # /system is the root on system-as-root
        {"mount": "/cache", "fs": "ext4", "size_kb": 594_944},
    ]
    parsed = survey.parse("".join(json.dumps(d) + "\n" for d in lines), "mr-eta-device")
    assert parsed.facts["disks"] == [
        {
            "name": "mmcblk0",
            "size_bytes": 30_777_344 * 512,
            "kind": "emmc",
            "transport": "mmc",
            "rotational": False,
        }
    ]
    assert {v["mount"]: v["size_bytes"] for v in parsed.facts["storage"]}["/data"] == 8_493_464 * 1024
    assert ["-s", "omega-serial-01", "shell", "df", "-k", "/data", "/system", "/cache"] in calls
    assert {c[3] for c in calls[1:]} <= {"getprop", "cat", "uname", "ip", "settings", "df"}


def test_adb_survey_without_storage_access_still_succeeds(tmp_path):
    """SELinux may refuse df and the block device files: no storage or disk line, exit 0."""
    _facts, lines, _calls = _adb(tmp_path, {"FAKE_ADB_NO_STORAGE": "1"})
    assert not {"storage", "disk"} & {d["kind"] for d in lines}
