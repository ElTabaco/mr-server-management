"""P2-D8: survey ingest of msm-survey/3 - disk lines (host-survey.sh: lsblk -J -b -d, else /sys/block;
adb-survey.sh: the eMMC), adb storage lines in KiB, the exclusions (A5), the format rule (A11: /3 only) and
the plan: disks as ONE replace, a notes-only disk list replaced by the measured disks (A9; a kind difference
is a conflict that keeps the notes kind unless --prefer survey). Synthetic values only."""

import json

import pytest
from test_ingest import GAMMA, _host, _run, api  # noqa: F401 - api is a fixture
from test_locksync import _http

from msm_inventory.ingest import survey

AT = "2026-01-08T12:00:00Z"
SRC = {"kind": "survey", "ref": f"survey:{GAMMA}@{AT}", "at": AT}
NOTES = {
    "kind": "notes",
    "ref": "vault:Projects/Server-Groups.md#mr-gamma-nas:L74",
    "at": "2026-12-11T00:00:00Z",
}


def _l(kind: str, facts, fmt: str = "msm-survey/3", host: str = GAMMA) -> str:
    return json.dumps({"format": fmt, "host": host, "at": AT, "kind": kind, "facts": facts})


def _lsblk(name, size, rota, tran, model, rm=False, type_="disk", **extra):
    return _l(
        "disk",
        {
            "source": "lsblk",
            "name": name,
            "type": type_,
            "size": size,
            "rota": rota,
            "rm": rm,
            "tran": tran,
            "model": model,
            **extra,
        },
    )


def _sysfs(name, sectors, rota, tran, model, rm=0, mmc_type=None):
    return _l(
        "disk",
        {
            "source": "sysfs",
            "name": name,
            "size_sectors": sectors,
            "rota": rota,
            "rm": rm,
            "tran": tran,
            "model": model,
            "mmc_type": mmc_type,
        },
    )


def _parse(*lines: str) -> survey.Survey:
    return survey.parse("\n".join([_l("os", {"os_name": "Debian"}), *lines]) + "\n", GAMMA)


# ---------------------------------------------------------------- format (A11)


def test_the_format_is_v3():
    assert survey.FORMAT == "msm-survey/3"


@pytest.mark.parametrize("old", ["msm-survey/2", "msm-survey/1"])
def test_older_survey_files_are_refused_with_a_resurvey_hint(old):
    with pytest.raises(survey.SurveyError, match="survey the host again with the current survey/ scripts"):
        survey.parse(_l("os", {"os_name": "Debian"}, fmt=old) + "\n", GAMMA)


def test_an_unknown_version_is_refused():
    with pytest.raises(survey.SurveyError, match="unsupported survey format version"):
        survey.parse(_l("os", {}, fmt="msm-survey/4") + "\n", GAMMA)


# ---------------------------------------------------------------- disk lines


def test_lsblk_disk_lines_become_disks():
    parsed = _parse(
        _lsblk("sda", 4_000_787_030_016, True, "sata", "EXAMPLE HDD 4T  "),
        _lsblk("nvme0n1", 512_110_190_592, False, "nvme", "Example NVMe 512"),
        _lsblk("sdb", 500_107_862_016, True, "usb", "Example USB Bridge"),  # an SSD behind a USB bridge (A9)
    )
    assert parsed.facts["disks"] == [
        {
            "name": "sda",
            "model": "EXAMPLE HDD 4T",
            "size_bytes": 4_000_787_030_016,
            "kind": "hdd",
            "transport": "sata",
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
        {
            "name": "sdb",
            "model": "Example USB Bridge",
            "size_bytes": 500_107_862_016,
            "kind": "hdd",
            "transport": "usb",
            "rotational": True,
        },
    ]


def test_old_lsblk_string_values_are_read():
    parsed = _parse(_lsblk("sda", "500107862016", "0", "sata", "Example SSD", rm="0"))
    assert parsed.facts["disks"] == [
        {
            "name": "sda",
            "model": "Example SSD",
            "size_bytes": 500_107_862_016,
            "kind": "ssd",
            "transport": "sata",
            "rotational": False,
        }
    ]


def test_sysfs_lines_count_512_byte_sectors():
    parsed = _parse(
        _sysfs("sata1", 7_814_037_168, 1, "sata", "EXAMPLE HDD 4T"),
        _sysfs("mmcblk0", 30_777_344, 0, None, None, mmc_type="MMC"),
        _sysfs("mmcblk1", 62_333_952, 0, None, None, mmc_type="SD"),
        _sysfs("vda", 41_943_040, None, None, None),
    )
    disks = {d["name"]: d for d in parsed.facts["disks"]}
    assert disks["sata1"]["size_bytes"] == 7_814_037_168 * 512 and disks["sata1"]["kind"] == "hdd"
    assert disks["mmcblk0"] == {
        "name": "mmcblk0",
        "size_bytes": 30_777_344 * 512,
        "kind": "emmc",
        "transport": "mmc",
        "rotational": False,
    }
    assert disks["mmcblk1"]["kind"] == "sd"
    assert disks["vda"] == {"name": "vda", "size_bytes": 41_943_040 * 512, "kind": "unknown"}


def test_a_removable_usb_disk_with_a_size_is_kind_usb():
    parsed = _parse(_lsblk("sdc", 32_015_679_488, True, "usb", "Example Stick", rm=True))
    assert parsed.facts["disks"][0]["kind"] == "usb"


@pytest.mark.parametrize(
    "line",
    [
        _lsblk("loop0", 4096, False, None, None, type_="loop"),
        _lsblk("loop1", 4096, False, None, None),
        _lsblk("ram0", 4096, False, None, None),
        _lsblk("zram0", 4096, False, None, None),
        _lsblk("dm-0", 4096, False, None, None),
        _lsblk("md2", 4096, False, None, None, type_="raid1"),
        _lsblk("md127", 4096, False, None, None),
        _lsblk("sr0", 1073741312, True, "sata", "Example DVD", rm=True, type_="rom"),
        _lsblk("nbd3", 0, False, None, None),
        _lsblk("mtdblock0", 4096, False, None, None),
        _lsblk("mmcblk0boot0", 4_194_304, False, None, None),
        _lsblk("mmcblk0rpmb", 4_194_304, False, None, None),
        _sysfs("synoboot", 245_760, 0, "usb", "Example Flash"),
        _lsblk("sdd", 0, False, "usb", "Example Card Reader", rm=True),  # an empty card reader
        _sysfs("sde", 0, 0, "usb", "Example Card Reader", rm=1),
    ],
)
def test_virtual_raid_boot_and_empty_removable_devices_are_excluded(line):
    parsed = _parse(line)
    assert parsed.facts["disks"] == [] and parsed.other == {"excluded-disk": 1}


def test_a_sizeless_fixed_disk_is_kept_without_a_size():
    parsed = _parse(_sysfs("sda", 0, 0, "sata", None))
    assert parsed.facts["disks"] == [{"name": "sda", "kind": "ssd", "transport": "sata", "rotational": False}]


@pytest.mark.parametrize(
    "facts",
    [
        {"source": "lsblk", "type": "disk", "size": 5},  # no name
        {"source": "lsblk", "name": "sda", "type": "disk", "size": -5},
        {"source": "lsblk", "name": "sda", "type": "disk", "size": "5 GB"},
        {"source": "lsblk", "name": "sda", "type": "disk", "size": 5.5},
        {"source": "lsblk", "name": "sda", "type": "disk", "rota": "maybe"},
        {"source": "lsblk", "name": "sda", "type": "disk", "rm": 2},
        {"source": "sysfs", "name": "sda", "size_sectors": True},
        {"source": "lsblk", "name": "sd\na", "type": "disk"},
    ],
)
def test_a_broken_disk_line_refuses_the_file(facts):
    with pytest.raises(survey.SurveyError, match="line 2"):
        _parse(_l("disk", facts))


def test_a_secret_shaped_disk_model_is_skipped_and_counted():
    parsed = _parse(_lsblk("sda", 5, False, "sata", "ghp_" + "A1b2C3d4E5" * 4))
    assert parsed.facts["disks"] == [] and parsed.skipped == [(2, "flagged-disk")]
    assert "ghp_" not in repr(parsed)


def test_adb_storage_lines_in_kib_become_bytes():
    parsed = _parse(
        _l("storage", {"mount": "/data", "fs": "ext4", "size_kb": 8_493_464}),
        _l("storage", {"mount": "/cache", "fs": None, "size_kb": None}),
    )
    assert parsed.facts["storage"] == [
        {"mount": "/data", "fs": "ext4", "size_bytes": 8_493_464 * 1024},
        {"mount": "/cache"},
    ]


# ---------------------------------------------------------------- plan (one replace, A9)

MEASURED = [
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
        "model": "EXAMPLE HDD 4T",
        "size_bytes": 4_000_787_030_016,
        "kind": "hdd",
        "transport": "sata",
        "rotational": True,
    },
    {
        "name": "sdc",
        "model": "Example USB Bridge",
        "size_bytes": 500_107_862_016,
        "kind": "hdd",
        "transport": "usb",
        "rotational": True,
    },
]


def _facts(disks=None):
    return {"hardware": {}, "os": {}, "interfaces": [], "storage": [], "disks": list(disks or [])}


def _stored(disks):
    return {"name": GAMMA, "disks": disks}


def _notes_list():
    hdd = {"size_bytes": 4 * 10**12, "kind": "hdd", "rotational": True}
    ssd = {"size_bytes": 500 * 10**9, "kind": "ssd", "transport": "usb"}
    return [
        {**hdd, "ord": 0, "attributes": {}, "sources": dict.fromkeys(hdd, NOTES)},
        {**hdd, "ord": 1, "attributes": {}, "sources": dict.fromkeys(hdd, NOTES)},
        {**ssd, "ord": 2, "attributes": {}, "sources": dict.fromkeys(ssd, NOTES)},
    ]


def test_first_survey_sets_every_disk_in_one_replace():
    plan = survey.plan(_stored([]), _facts(MEASURED), SRC, False)
    assert plan.body["disks"] == [{**d, "sources": dict.fromkeys(d, SRC)} for d in MEASURED]
    assert [c[0] for c in plan.changes] == ["disks[sda]", "disks[sdb]", "disks[sdc]"]
    assert plan.conflicts == []


def test_a_survey_without_disk_lines_leaves_the_disks_alone():
    plan = survey.plan(_stored(_notes_list()), _facts([]), SRC, False)
    assert "disks" not in plan.body and plan.changes == []


def test_a_notes_only_list_is_replaced_by_the_measured_disks_and_the_kind_conflict_is_kept():
    plan = survey.plan(_stored(_notes_list()), _facts(MEASURED), SRC, False)
    rows = {d["name"]: d for d in plan.body["disks"]}
    assert set(rows) == {"sda", "sdb", "sdc"}
    assert rows["sda"]["size_bytes"] == 4_000_787_030_016 and rows["sda"]["sources"]["size_bytes"] == SRC
    # the USB bridge reports rotational: the notes say ssd -> conflict, the notes kind (and its source) stays
    assert rows["sdc"]["kind"] == "ssd" and rows["sdc"]["sources"]["kind"] == NOTES
    assert plan.conflicts == [("disks[sdc].kind", "ssd", "notes", "hdd")]
    assert any(path == "disks" for path, _old, _new in plan.changes)  # the replacement is shown (dry-run)


def test_prefer_survey_takes_the_measured_kind_too():
    plan = survey.plan(_stored(_notes_list()), _facts(MEASURED), SRC, True)
    assert {d["name"]: d["kind"] for d in plan.body["disks"]}["sdc"] == "hdd"
    assert plan.conflicts == [] and ("disks[sdc].kind", "ssd", "hdd") in plan.changes


def test_measured_disks_are_matched_by_device_name_on_a_resurvey():
    stored = [
        {**d, "ord": i, "attributes": {}, "sources": dict.fromkeys(d, SRC)} for i, d in enumerate(MEASURED)
    ]
    assert survey.plan(_stored(stored), _facts(MEASURED), SRC, False).body == {}
    grown = [*MEASURED[:2], {**MEASURED[2], "size_bytes": 1_000_204_886_016}, {**MEASURED[0], "name": "sdd"}]
    plan = survey.plan(_stored(stored), _facts(grown), SRC, False)
    assert plan.conflicts == [("disks[sdc].size_bytes", 500_107_862_016, "survey", 1_000_204_886_016)]
    assert [d["name"] for d in plan.body["disks"]] == ["sda", "sdb", "sdc", "sdd"]  # a missing disk is kept
    assert {d["name"]: d["size_bytes"] for d in plan.body["disks"]}["sdc"] == 500_107_862_016
    plan = survey.plan(_stored(stored), _facts(grown), SRC, True)
    assert {d["name"]: d["size_bytes"] for d in plan.body["disks"]}["sdc"] == 1_000_204_886_016


# ---------------------------------------------------------------- end to end


def test_survey_ingest_writes_the_disks_and_replaces_a_notes_list(api, tmp_path):  # noqa: F811
    url, _admin = api
    notes = [{k: v for k, v in d.items() if k not in ("ord", "attributes")} for d in _notes_list()]
    _http(url, "PUT", f"/hosts/{GAMMA}/facts", {"disks": notes})
    path = tmp_path / "survey.jsonl"
    lines = [
        _l("os", {"os_name": "Debian", "device_hostname": None}),
        _l("interface", {"ifname": "eth0", "ip": "192.0.2.30/24", "mac": None, "addrs": ["192.0.2.30/24"]}),
        _lsblk("sda", 4_000_787_030_016, True, "sata", "EXAMPLE HDD 4T"),
        _lsblk("sdb", 4_000_787_030_016, True, "sata", "EXAMPLE HDD 4T"),
        _lsblk("sdc", 500_107_862_016, True, "usb", "Example USB Bridge"),
        _lsblk("loop0", 4096, False, None, None, type_="loop"),
    ]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path), "--dry-run"])
    assert code == 1, err  # the kind conflict stays open
    assert "set disks = " in out and "conflict disks[sdc].kind" in out and "excluded-disk=1" in out
    assert len(_host(url, GAMMA)["disks"]) == 3 and "name" not in _host(url, GAMMA)["disks"][0]
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path)])
    disks = _host(url, GAMMA)["disks"]
    assert [d["name"] for d in disks] == ["sda", "sdb", "sdc"]
    assert disks[2]["kind"] == "ssd" and disks[2]["sources"]["kind"]["kind"] == "notes"
    assert disks[0]["sources"]["size_bytes"]["kind"] == "survey"
