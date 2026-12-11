"""P2-D7 survey ingest (B1 identity, B2 link addresses, B3 flagged storage lines, CPU threads).

B1: survey/host-survey.sh labels its lines with the inventory name the caller passes ($1) and reports
`uname -n` as os.device_hostname. A caller-set label proves nothing, so survey-ingest proves the identity
itself: the stored primary IP must be among the surveyed addresses AND, when the host has a stored
device_hostname, the surveyed device_hostname must equal it (case-insensitive). Else the file is refused
(exit 2), nothing is written, and no value is printed.
B2: a link address is 1-20 colon-joined hex bytes; only a 6-byte one is a MAC (others: mac dropped, counted
`non-ethernet-mac`); an all-zero address of any length is no address; sit/ip6tnl/gre are virtual;
non-hex text still refuses the file.
B3: a storage line with a secret-shaped value is skipped and counted (`flagged-storage`); a flagged
hardware/os value still refuses the file.
All names are synthetic (Greek letters), all addresses RFC 5737.
"""

import json

import pytest
from test_ingest import GAMMA, _host, _line, _run, api  # noqa: F401 - api is a fixture

from msm_inventory.ingest import survey

OS_LINE = _line("os", {"os_name": "Debian", "device_hostname": "gamma-box"})
NIC_LINE = _line("interface", {"ifname": "eth0", "ip": "192.0.2.30/24", "mac": "00:00:5e:00:53:30"})


def _parse(*lines: str) -> survey.Survey:
    return survey.parse("\n".join([OS_LINE, NIC_LINE, *lines]) + "\n", GAMMA)


def _doc(primary="192.0.2.30", device_hostname=None) -> dict:
    nics = [{"ip": primary, "is_primary": True}] if primary else []
    return {"name": GAMMA, "device_hostname": device_hostname, "interfaces": nics}


# ---------------------------------------------------------------- B1 identity


def test_b1_the_device_hostname_and_all_addresses_are_read_from_the_survey():
    parsed = _parse(
        _line("interface", {"ifname": "docker0", "ip": "198.51.100.1/24", "mac": "00:00:5e:00:53:01"}),
        _line("interface", {"ifname": "lo", "ip": "127.0.0.1/8", "mac": "00:00:00:00:00:00"}),
    )
    assert parsed.device_hostname == "gamma-box"
    assert parsed.addresses == {"192.0.2.30"}  # loopback and (P2-D7 R5) virtual interfaces prove nothing
    assert "device_hostname" not in parsed.facts["os"]


@pytest.mark.parametrize(
    ("doc", "ok"),
    [
        (_doc(), True),
        (_doc(device_hostname="gamma-box"), True),
        (_doc(device_hostname="GAMMA-BOX"), True),
        (_doc(primary="192.0.2.99"), False),
        (_doc(device_hostname="delta-box"), False),
        (_doc(primary=None), False),
    ],
)
def test_b1_identity_needs_the_primary_ip_and_the_stored_device_hostname(doc, ok):
    reason = survey.identity(doc, _parse())
    assert (reason is None) is ok
    if not ok:
        assert "192.0.2" not in reason and "delta-box" not in reason and "gamma-box" not in reason


def test_b1_a_survey_without_device_hostname_fails_a_host_that_has_one():
    parsed = survey.parse(_line("os", {"os_name": "Debian"}) + "\n" + NIC_LINE + "\n", GAMMA)
    assert parsed.device_hostname is None
    assert survey.identity(_doc(), parsed) is None
    assert survey.identity(_doc(device_hostname="gamma-box"), parsed) is not None


def test_b1_survey_ingest_refuses_an_unproven_identity_and_writes_nothing(api, tmp_path):  # noqa: F811
    url, _admin = api
    before = _host(url, GAMMA)
    path = tmp_path / "s.jsonl"
    other_nic = _line("interface", {"ifname": "eth0", "ip": "192.0.2.77/24", "mac": "00:00:5e:00:53:77"})
    hw = _line("hardware", {"cpu": "example-cpu-9"})
    path.write_text("\n".join([OS_LINE, other_nic, hw]) + "\n", encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path)])
    assert code == 2 and "identity" in err and "192.0.2.77" not in out + err
    assert _host(url, GAMMA) == before


def test_b1_survey_ingest_accepts_a_proven_identity(api, tmp_path):  # noqa: F811
    url, _admin = api
    path = tmp_path / "s.jsonl"
    hw = _line("hardware", {"cpu": "example-cpu-9", "cpu_cores": 4, "cpu_threads": 8})
    path.write_text("\n".join([OS_LINE, NIC_LINE, hw]) + "\n", encoding="utf-8")
    code, _out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path)])
    assert code == 0, err
    hw_doc = _host(url, GAMMA)["hardware"]
    assert (hw_doc["cpu_cores"], hw_doc["cpu_threads"]) == (4, 8)
    assert hw_doc["sources"]["cpu_threads"]["kind"] == "survey"


# ---------------------------------------------------------------- B2 link addresses


def test_b2_a_short_all_zero_link_address_without_ip_is_an_interface_without_address():
    parsed = _parse(_line("interface", {"ifname": "eth9", "ip": None, "mac": "00:00:00:00"}))
    assert parsed.other == {"interface-without-address": 1}


@pytest.mark.parametrize("ifname", ["sit0", "ip6tnl0", "gre0"])
def test_b2_tunnel_interfaces_are_virtual(ifname):
    parsed = _parse(_line("interface", {"ifname": ifname, "ip": "192.0.2.61/24", "mac": "00:00:00:00"}))
    assert parsed.other == {"virtual-interface": 1}


def test_b2_a_20_byte_link_address_keeps_the_interface_without_mac():
    long_addr = ":".join(["a0"] * 20)
    parsed = _parse(_line("interface", {"ifname": "ib0", "ip": "192.0.2.62/24", "mac": long_addr}))
    assert {"ifname": "ib0", "ip": "192.0.2.62"} in parsed.facts["interfaces"]
    assert parsed.other == {"non-ethernet-mac": 1}


def test_b2_an_all_zero_six_byte_address_is_no_mac():
    parsed = _parse(_line("interface", {"ifname": "eth3", "ip": "192.0.2.63/24", "mac": "00:00:00:00:00:00"}))
    assert {"ifname": "eth3", "ip": "192.0.2.63"} in parsed.facts["interfaces"]


@pytest.mark.parametrize("mac", ["zz:00:00:00:00:00", ":".join(["a0"] * 21), "a0:", "a0b0c0", "0:1:2:3:4:5"])
def test_b2_non_hex_or_oversized_link_addresses_still_refuse_the_file(mac):
    with pytest.raises(survey.SurveyError, match=r"^line 3: mac"):
        _parse(_line("interface", {"ifname": "eth4", "ip": "192.0.2.64/24", "mac": mac}))


# ---------------------------------------------------------------- B3 flagged lines


def _secret_shaped() -> str:
    return "/srv/" + "aZ9" * 15  # a 45-char mixed run: no word, no path of words


def test_b3_a_flagged_storage_line_is_skipped_and_counted():
    parsed = _parse(
        _line("storage", {"mount": _secret_shaped(), "fs": "ext4", "size_mb": 10}),
        _line("storage", {"mount": "/srv/omega", "fs": "ext4", "size_mb": 10}),
    )
    assert [v["mount"] for v in parsed.facts["storage"]] == ["/srv/omega"]
    assert parsed.other == {"flagged-storage": 1}


def test_b3_a_camel_case_nas_share_path_is_a_volume():
    mount = "/volume9/@appdata/ContainerManager/all_shares/omega-box"
    parsed = _parse(_line("storage", {"mount": mount, "fs": "btrfs", "size_mb": 10}))
    assert [v["mount"] for v in parsed.facts["storage"]] == [mount] and parsed.other == {}


@pytest.mark.parametrize("kind", ["hardware", "os"])
def test_b3_a_flagged_hardware_or_os_value_still_refuses_the_file(kind):
    with pytest.raises(survey.SurveyError, match=r"^line 3: .* looks like a secret"):
        _parse(_line(kind, {"arch": _secret_shaped()}))


# ---------------------------------------------------------------- CPU threads


def test_cpu_threads_is_a_positive_integer_fact():
    parsed = _parse(_line("hardware", {"cpu_cores": 4, "cpu_threads": 8}))
    assert parsed.facts["hardware"] == {"cpu_cores": 4, "cpu_threads": 8}
    with pytest.raises(survey.SurveyError, match="cpu_threads must be a positive integer"):
        _parse(_line("hardware", {"cpu_threads": 0}))


def test_the_fixture_survey_carries_the_p2d7_forms():
    from test_ingest import FIX

    lines = [json.loads(x) for x in (FIX / "survey.jsonl").read_text(encoding="utf-8").splitlines()]
    hw = next(x["facts"] for x in lines if x["kind"] == "hardware")
    assert {"cpu_cores", "cpu_threads"} <= set(hw)
    assert next(x["facts"] for x in lines if x["kind"] == "os").get("device_hostname")
    macs = [x["facts"].get("mac") for x in lines if x["kind"] == "interface"]
    assert "00:00:00:00" in macs  # a tunnel's 4-byte all-zero link address (the real form)


def test_cpu_threads_round_trips_through_export_and_the_snapshot_validator(api, tmp_path):  # noqa: F811
    from test_locksync import _http

    from msm_inventory import snapshot

    url, _admin = api
    src = {"kind": "owner", "ref": "owner:2026-12-10", "at": "2026-12-10T00:00:00Z"}
    body = {
        "hardware": {"cpu_cores": 8, "cpu_threads": 16, "sources": {"cpu_cores": src, "cpu_threads": src}}
    }
    _http(url, "PUT", f"/hosts/{GAMMA}/facts", body)
    doc = _http(url, "GET", "/export")
    gamma = next(h for h in doc["hosts"] if h["name"] == GAMMA)
    assert (gamma["hardware"]["cpu_cores"], gamma["hardware"]["cpu_threads"]) == (8, 16)
    assert snapshot.validate(doc) == []
    with pytest.raises(Exception, match="422"):
        _http(
            url,
            "PUT",
            f"/hosts/{GAMMA}/facts",
            {"hardware": {"cpu_threads": 0, "sources": {"cpu_threads": src}}},
        )
