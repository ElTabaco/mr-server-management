"""P2-D7 rework (review findings R1, R5, R6, R7, R13 of PR #7): survey format version, identity proof, ADB
device_hostname, skipped lines.

R1: hardware.cpu_cores changed meaning in 0.1.1 (physical cores; logical CPUs are cpu_threads). A file of the
older scripts carried logical CPUs in cpu_cores, so after migration 0005 (cpu_cores NULL) it would write the
logical count into cpu_cores again. Both scripts now print `msm-survey/2`; survey.parse refuses a
`msm-survey/1` line (and any other msm-survey version) with a re-survey hint, and refuses a hardware line that
carries cpu_cores without a cpu_threads key (old semantics under a new label).
R5: only addresses of non-virtual, non-loopback interfaces prove the identity; an interface line may list
every address of the interface (`addrs`), so a secondary or IPv6 primary address proves it too; an identity
resting on the primary IP alone is reported (notice + the surveyed device_hostname to store).
R6: adb-survey.sh reports device_hostname (getprop net.hostname, else `settings get global device_name`) and
cpu_threads.
R7: skipped lines are listed with their line number and reason (never a value); a flagged export line is
skipped like a flagged storage line.
R13: the broadcast link address ff:ff:ff:ff:ff:ff is no MAC.
All names are synthetic (Greek letters), all addresses RFC 5737 / RFC 3849.
"""

import json

import pytest
from test_ingest import FIX, GAMMA, _host, _run, api  # noqa: F401 - api is a fixture

from msm_inventory.ingest import survey

AT = "2026-01-08T12:00:00Z"


def _l(kind: str, facts, fmt: str = survey.FORMAT, host: str = GAMMA) -> str:
    return json.dumps({"format": fmt, "host": host, "at": AT, "kind": kind, "facts": facts})


OS_LINE = _l("os", {"os_name": "Debian", "device_hostname": "gamma-box"})
NIC_LINE = _l("interface", {"ifname": "eth0", "ip": "192.0.2.30/24", "mac": "00:00:5e:00:53:30"})


def _parse(*lines: str) -> survey.Survey:
    return survey.parse("\n".join([OS_LINE, NIC_LINE, *lines]) + "\n", GAMMA)


def _doc(primary="192.0.2.30", device_hostname=None) -> dict:
    nics = [{"ip": primary, "is_primary": True}] if primary else []
    return {"name": GAMMA, "device_hostname": device_hostname, "interfaces": nics}


# ---------------------------------------------------------------- R1 format version


def test_r1_the_survey_format_is_the_current_version():
    assert survey.FORMAT == "msm-survey/3"  # P2-D8 (0.2.0): disk lines; 0.1.1 printed msm-survey/2


def test_r1_a_file_of_the_pre_0_1_1_scripts_is_refused_with_a_re_survey_hint():
    """The reviewer's reproduction: a 0.1.0 hardware line (cpu_cores = logical CPUs, no cpu_threads)."""
    old = [
        _l("os", {"os_name": "Debian", "device_hostname": "gamma-box"}, fmt="msm-survey/1"),
        _l("interface", {"ifname": "eth0", "ip": "192.0.2.30/24"}, fmt="msm-survey/1"),
        _l("hardware", {"cpu": "example-cpu-3", "cpu_cores": 16}, fmt="msm-survey/1"),
    ]
    with pytest.raises(survey.SurveyError, match=r"^line 1: msm-survey/1 .*survey the host again"):
        survey.parse("\n".join(old) + "\n", GAMMA)


@pytest.mark.parametrize("fmt", ["msm-survey/1", "msm-survey/2", "msm-survey/4", "msm-survey/"])
def test_r1_a_single_line_of_another_survey_version_refuses_the_file(fmt):
    with pytest.raises(survey.SurveyError, match=r"^line 3: "):
        _parse(_l("hardware", {"cpu": "example-cpu-3"}, fmt=fmt))


def test_r1_lines_without_any_survey_format_are_still_only_counted():
    parsed = survey.parse(
        "\n".join([OS_LINE, NIC_LINE, '{"note": "x"}', '{"format": "other/1"}']) + "\n", GAMMA
    )
    assert parsed.ignored == 2


def test_r1_cpu_cores_without_a_cpu_threads_key_refuses_the_file():
    with pytest.raises(survey.SurveyError, match=r"^line 3: cpu_cores without cpu_threads"):
        _parse(_l("hardware", {"cpu": "example-cpu-3", "cpu_cores": 16}))


def test_r1_cpu_cores_with_a_null_cpu_threads_key_is_accepted():
    parsed = _parse(_l("hardware", {"cpu_cores": 4, "cpu_threads": None}))
    assert parsed.facts["hardware"] == {"cpu_cores": 4}


def test_r1_survey_ingest_of_a_pre_0_1_1_file_writes_nothing(api, tmp_path):  # noqa: F811
    url, _admin = api
    before = _host(url, GAMMA)
    rows = [json.loads(x) for x in (FIX / "survey.jsonl").read_text(encoding="utf-8").splitlines()]
    for row in rows:
        row["format"] = "msm-survey/1"
        if row["kind"] == "hardware":
            row["facts"]["cpu_cores"] = 16
            del row["facts"]["cpu_threads"]
    path = tmp_path / "old.jsonl"
    path.write_text("".join(json.dumps(r) + "\n" for r in rows), encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path), "--dry-run"])
    assert code == 2 and "msm-survey/1" in err and "set " not in out, out + err
    code, _out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path)])
    assert code == 2, err
    assert _host(url, GAMMA) == before


def test_r1_the_fixture_survey_is_the_current_version():
    rows = [json.loads(x) for x in (FIX / "survey.jsonl").read_text(encoding="utf-8").splitlines()]
    assert {r["format"] for r in rows} == {survey.FORMAT}


# ---------------------------------------------------------------- R5 identity proof


def test_r5_addresses_of_virtual_interfaces_prove_nothing():
    parsed = _parse(
        _l("interface", {"ifname": "docker0", "ip": "198.51.100.1/24", "mac": "00:00:5e:00:53:01"}),
        _l("interface", {"ifname": "tailscale0", "ip": "198.51.100.7/32"}),
    )
    assert parsed.addresses == {"192.0.2.30"}
    assert survey.identity(_doc(primary="198.51.100.1"), parsed) is not None
    assert survey.identity(_doc(primary="198.51.100.7"), parsed) is not None


def test_r5_every_address_of_an_interface_proves_the_identity():
    nic = {
        "ifname": "eth0",
        "ip": "192.0.2.30/24",
        "addrs": ["192.0.2.30/24", "192.0.2.31/24", "2001:db8::30/64"],
    }
    parsed = survey.parse("\n".join([OS_LINE, _l("interface", nic)]) + "\n", GAMMA)
    assert parsed.addresses == {"192.0.2.30", "192.0.2.31", "2001:db8::30"}
    assert survey.identity(_doc(primary="192.0.2.31"), parsed) is None
    assert survey.identity(_doc(primary="2001:db8::30"), parsed) is None
    assert parsed.facts["interfaces"] == [{"ifname": "eth0", "ip": "192.0.2.30"}]  # addrs are no fact


def test_r5_addrs_of_a_virtual_interface_prove_nothing():
    nic = {"ifname": "cni0", "ip": "198.51.100.1/24", "addrs": ["198.51.100.1/24", "198.51.100.2/24"]}
    parsed = _parse(_l("interface", nic))
    assert parsed.addresses == {"192.0.2.30"}


@pytest.mark.parametrize(
    "addrs",
    ["192.0.2.31/24", ["192.0.2.999/24"], [7], ["192.0.2.1/24"] * 65],  # at most 64 addresses per interface
)
def test_r5_bad_addrs_refuse_the_file(addrs):
    with pytest.raises(survey.SurveyError, match=r"^line 3: addrs"):
        _parse(_l("interface", {"ifname": "eth1", "ip": "192.0.2.40/24", "addrs": addrs}))


def test_r5_an_identity_resting_on_the_primary_ip_alone_is_reported():
    parsed = _parse()
    notice = survey.identity_notice(_doc(), parsed)
    assert notice is not None and "primary IP only" in notice and '"gamma-box"' in notice
    assert survey.identity_notice(_doc(device_hostname="gamma-box"), parsed) is None


def test_r5_survey_ingest_prints_the_ip_only_notice(api, tmp_path):  # noqa: F811
    url, _admin = api
    assert not _host(url, GAMMA).get("device_hostname")
    path = tmp_path / "s.jsonl"
    path.write_text("\n".join([OS_LINE, NIC_LINE]) + "\n", encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path), "--dry-run"])
    assert code == 0, err
    assert "primary IP only" in out and '"gamma-box"' in out


# ---------------------------------------------------------------- R7 skipped lines


def _secret_shaped() -> str:
    return "/srv/" + "aZ9" * 15  # a 45-char mixed run: no word, no path of words


def test_r7_skipped_lines_carry_their_line_number_and_reason():
    parsed = _parse(
        _l("storage", {"mount": _secret_shaped(), "fs": "ext4", "size_mb": 10}),
        _l("storage", {"mount": "/srv/omega", "fs": "ext4", "size_mb": 10}),
        _l("export", {"path": _secret_shaped(), "rule": "192.0.2.0/24(ro)"}),
    )
    assert parsed.skipped == [(3, "flagged-storage"), (5, "flagged-export")]
    assert parsed.other == {"flagged-storage": 1, "flagged-export": 1}
    assert [v["mount"] for v in parsed.facts["storage"]] == ["/srv/omega"]


def test_r7_survey_ingest_prints_the_skipped_line_numbers_never_the_value(api, tmp_path):  # noqa: F811
    url, _admin = api
    path = tmp_path / "s.jsonl"
    flagged = _l("storage", {"mount": _secret_shaped(), "fs": "ext4", "size_mb": 10})
    path.write_text("\n".join([OS_LINE, NIC_LINE, flagged]) + "\n", encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path), "--dry-run"])
    assert code == 0, err
    assert "skipped 1 line(s): L3 (flagged-storage)" in out
    assert "aZ9" not in out + err


# ---------------------------------------------------------------- R13 broadcast link address


def test_r13_the_broadcast_link_address_is_no_mac():
    parsed = _parse(_l("interface", {"ifname": "eth5", "ip": "192.0.2.65/24", "mac": "ff:ff:ff:ff:ff:ff"}))
    assert {"ifname": "eth5", "ip": "192.0.2.65"} in parsed.facts["interfaces"]
    assert "non-ethernet-mac" not in parsed.other
