"""P2-D7 rework: the survey scripts print the current format (R1; msm-survey/3 since P2-D8), host-survey.sh
lists every address of an interface (R5), adb-survey.sh reports device_hostname and cpu_threads (R6). Fake
tools only; every value is synthetic (RFC 5737 / RFC 3849 addresses)."""

import json
import os

from test_survey_scripts import ADB_SURVEY, _fake_adb_path, _run_copy, _validate, violations
from test_survey_scripts_p2d7 import _survey

from msm_inventory.ingest import survey

# `ip -o addr show dev IF` of one interface: two IPv4 addresses, a global and a link-local IPv6 address
FAKE_IP = (
    "2: omega0    inet 192.0.2.30/24 brd 192.0.2.255 scope global omega0\n"
    "2: omega0    inet 192.0.2.31/24 brd 192.0.2.255 scope global secondary omega0\n"
    "2: omega0    inet6 2001:db8::30/64 scope global \n"
    "2: omega0    inet6 fe80::5efe:c000:21e/64 scope link \n"
)


def test_r1_host_survey_prints_the_current_format(tmp_path):
    lines, _facts = _survey(tmp_path, ["mr-omega-device"])
    assert {d["format"] for d in lines} == {"msm-survey/3"} == {survey.FORMAT}


def test_r5_host_survey_lists_every_address_and_keeps_the_first_ipv4_as_ip(tmp_path):
    lines, _facts = _survey(tmp_path, ["mr-omega-device"], tools={"ip": FAKE_IP})
    nics = [d["facts"] for d in lines if d["kind"] == "interface"]
    assert nics, lines
    for nic in nics:
        assert nic["ip"] == "192.0.2.30/24"
        assert nic["addrs"] == ["192.0.2.30/24", "192.0.2.31/24", "2001:db8::30/64", "fe80::5efe:c000:21e/64"]
    parsed = survey.parse("".join(json.dumps(d) + "\n" for d in lines), "mr-omega-device")
    if parsed.facts["interfaces"]:  # a container may only have lo + virtual interfaces
        assert {"192.0.2.31", "2001:db8::30"} <= parsed.addresses


def test_r5_host_survey_without_ip_prints_no_addrs(tmp_path):
    lines, _facts = _survey(tmp_path, hide=("ip",))
    for nic in (d["facts"] for d in lines if d["kind"] == "interface"):
        assert nic.get("ip") is None and nic.get("addrs") in (None, [])


def _adb(tmp_path, env_extra=None):
    bin_dir = _fake_adb_path(tmp_path)
    log = tmp_path / "adblog" / "calls"
    log.parent.mkdir(exist_ok=True)
    env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}", "FAKE_ADB_LOG": str(log)}
    res, changed = _run_copy(
        tmp_path, ADB_SURVEY, ["omega-serial-01", "mr-eta-device"], {**env, **(env_extra or {})}
    )
    assert res.returncode == 0, res.stderr
    assert changed == []
    lines = _validate(res.stdout)
    calls = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    return {d["kind"]: d["facts"] for d in lines}, lines, calls


def test_r6_adb_survey_reports_net_hostname_as_device_hostname_and_cpu_threads(tmp_path):
    facts, lines, _calls = _adb(tmp_path)
    assert {d["format"] for d in lines} == {survey.FORMAT}
    assert facts["os"]["device_hostname"] == "omega-box"
    assert facts["hardware"]["cpu_threads"] == 4 and "cpu_cores" not in facts["hardware"]
    parsed = survey.parse("".join(json.dumps(d) + "\n" for d in lines), "mr-eta-device")
    assert parsed.device_hostname == "omega-box" and parsed.facts["hardware"]["cpu_threads"] == 4
    doc = {
        "name": "mr-eta-device",
        "device_hostname": "OMEGA-BOX",
        "interfaces": [{"ip": "192.0.2.77", "is_primary": True}],
    }
    assert survey.identity(doc, parsed) is None


def test_r6_without_net_hostname_the_device_name_setting_is_used(tmp_path):
    facts, _lines, calls = _adb(tmp_path, {"FAKE_ADB_NO_NET_HOSTNAME": "1"})
    assert facts["os"]["device_hostname"] == "Omega Tablet"
    assert ["-s", "omega-serial-01", "shell", "settings", "get", "global", "device_name"] in calls


def test_r6_an_unset_device_name_setting_is_no_device_hostname(tmp_path):
    facts, _lines, _calls = _adb(tmp_path, {"FAKE_ADB_NO_NET_HOSTNAME": "1", "FAKE_ADB_NO_DEVICE_NAME": "1"})
    assert facts["os"]["device_hostname"] is None


def test_r6_the_static_rule_allows_settings_get_only():
    assert violations('#!/bin/sh\nx=$(adb -s "$SERIAL" shell settings get global device_name)\n') == []
    assert violations('#!/bin/sh\nadb -s "$SERIAL" shell settings put global device_name x\n') != []
    assert violations('#!/bin/sh\nadb -s "$SERIAL" shell settings delete global device_name\n') != []
