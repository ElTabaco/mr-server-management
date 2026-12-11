"""T38: survey ingest + notes extraction / ingest (plan 1.9, A2, s3, c2-e5; coder notes B12-F1, B12-F2,
T23-FFIX-3).

    inventory survey-ingest HOST FILE [--dry-run] [--prefer survey]
    inventory extract-notes --vault F [--skills DIR] --out proposals.json
    inventory ingest proposals.json [--dry-run] [--select ID ...]

Every file is a tmp copy of the T58B fixtures; the API runs on a seeded test database.
"""

import io
import json
import os
import re
import shutil
from pathlib import Path

import pytest
from cli_fixtures import RW, dead_url, running_api
from test_locksync import _http

from msm_inventory import cli
from msm_inventory.ingest import notes, survey

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
GAMMA, ALPHA = "mr-gamma-nas", "mr-alpha-server"


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _run(tmp: Path, url: str, args: list[str]):
    cfg = tmp / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(tmp / "state"), "paths": {}}), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _host(url: str, name: str) -> dict:
    return _http(url, "GET", f"/hosts/{name}")


def _survey(tmp: Path) -> Path:
    path = tmp / "survey.jsonl"
    shutil.copy(FIX / "survey.jsonl", path)
    return path


# ---------------------------------------------------------------- survey


def test_survey_lines_become_facts_and_other_lines_are_counted():
    lines = (FIX / "survey.jsonl").read_text(encoding="utf-8")
    parsed = survey.parse(lines, GAMMA)
    assert parsed.facts["hardware"] == {
        "cpu": "example-cpu-3",
        "cpu_cores": 4,
        "cpu_threads": 8,
        "memory_mb": 8192,
        "arch": "x86_64",
        "model": "example-board-3",
    }
    assert parsed.facts["os"]["os_name"] == "Debian" and parsed.facts["os"]["kernel"] == "6.12.0-example"
    # B16:s1: ADDRESS/PREFIX -> address; loopback, virtual and address-less interfaces are counted, not kept
    assert parsed.facts["interfaces"] == [{"ifname": "eth0", "ip": "192.0.2.30", "mac": "00:00:5e:00:53:30"}]
    assert parsed.other == {
        "loopback": 1,
        "virtual-interface": 3,  # docker0, veth, sit0 (P2-D7 B2: a 4-byte all-zero link address)
        "interface-without-address": 1,
        "service": 1,
        "listen": 1,
        "excluded-disk": 1,  # P2-D8: the RAID device md2 of the lsblk line
    }
    assert [d["name"] for d in parsed.facts["disks"]] == ["sda", "sdb", "sdc"]
    assert parsed.ref == f"survey:{GAMMA}@2026-01-08T12:00:00Z"
    vols = {v["mount"]: v for v in parsed.facts["storage"]}
    assert set(vols) == {"/", "/srv/export/example"}
    assert vols["/srv/export/example"] == {
        "mount": "/srv/export/example",
        "fs": "ext4",
        "size_bytes": 2097152 * 1024 * 1024,
        "export_rule": "192.0.2.0/24(ro)",
    }
    assert parsed.ignored == 0
    other = survey.parse(lines + '{"note": "not a survey line"}\n', GAMMA)
    assert other.ignored == 1


def test_a_survey_of_another_host_is_refused():
    lines = (FIX / "survey.jsonl").read_text(encoding="utf-8")
    with pytest.raises(survey.SurveyError):
        survey.parse(lines, ALPHA)


def test_survey_ingest_writes_facts_with_survey_sources(api, tmp_path):
    url, _admin = api
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(_survey(tmp_path))])
    assert code == 0, err
    host = _host(url, GAMMA)
    assert host["hardware"]["cpu"] == "example-cpu-3" and host["hardware"]["memory_mb"] == 8192
    assert host["hardware"]["sources"]["cpu"]["kind"] == "survey"
    assert host["hardware"]["sources"]["cpu"]["ref"] == f"survey:{GAMMA}@2026-01-08T12:00:00Z"
    assert host["os"]["os_version"] == "13" and host["os"]["sources"]["kernel"]["kind"] == "survey"
    # B16:s1: the surveyed address is the stored primary interface - ifname and mac are set on it, nothing new
    assert len(host["interfaces"]) == 1
    nic = host["interfaces"][0]
    assert nic["ip"] == "192.0.2.30" and nic["is_primary"] and nic["ifname"] == "eth0"
    assert nic["mac"] == "00:00:5e:00:53:30" and nic["sources"]["mac"]["kind"] == "survey"
    assert {v["mount"] for v in host["storage"]} == {"/", "/srv/export/example"}
    assert "hardware.cpu" in out and "127.0.0.1" not in out


def test_survey_ingest_dry_run_writes_nothing(api, tmp_path):
    url, _admin = api
    before = _host(url, GAMMA)
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(_survey(tmp_path)), "--dry-run"])
    assert code == 0, err
    assert "dry-run" in out and _host(url, GAMMA) == before


def _notes_value(url: str) -> None:
    ref = "vault:Projects/Server-Groups.md#mr-gamma-nas:L20"
    src = {"kind": "notes", "ref": ref, "at": "2026-12-09T00:00:00Z"}
    _http(
        url, "PUT", f"/hosts/{GAMMA}/facts", {"hardware": {"memory_mb": 4096, "sources": {"memory_mb": src}}}
    )


def test_a_conflict_with_a_notes_value_is_reported_not_overwritten(api, tmp_path):
    url, _admin = api
    _notes_value(url)
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(_survey(tmp_path))])
    assert code == 1, err  # an open conflict
    assert "conflict hardware.memory_mb" in out and "notes" in out
    hw = _host(url, GAMMA)["hardware"]
    assert hw["memory_mb"] == 4096 and hw["sources"]["memory_mb"]["kind"] == "notes"
    assert hw["cpu"] == "example-cpu-3"  # the other facts are written


def test_prefer_survey_overwrites_and_restamps_the_source(api, tmp_path):
    url, _admin = api
    _notes_value(url)
    code, _out, err = _run(
        tmp_path, url, ["survey-ingest", GAMMA, str(_survey(tmp_path)), "--prefer", "survey"]
    )
    assert code == 0, err
    hw = _host(url, GAMMA)["hardware"]
    assert hw["memory_mb"] == 8192 and hw["sources"]["memory_mb"]["kind"] == "survey"


def test_the_facts_route_refuses_secret_shaped_and_unknown_columns(api):
    url, _admin = api
    for body in (
        {"hardware": {"cpu": "ghp_" + "Ab1" * 12}},
        {"hardware": {"password": "x"}},
        {"os": {"kernel": "a\nb"}},
    ):
        with pytest.raises(Exception, match="422"):
            _http(url, "PUT", f"/hosts/{GAMMA}/facts", body)


# ---------------------------------------------------------------- notes


def test_extract_notes_gives_proposals_with_file_and_line_refs(tmp_path):
    vault = tmp_path / "Server-Groups.md"
    shutil.copy(FIX / "Server-Groups.md", vault)
    doc = notes.extract(vault.read_text(encoding="utf-8"), "Projects/Server-Groups.md")
    assert doc["format"] == "msm-proposals/1"
    alpha = [p for p in doc["proposals"] if p["host"] == ALPHA]
    lines = vault.read_text(encoding="utf-8").splitlines()
    cpu = next(p for p in alpha if p["field"] == "hardware.cpu")
    assert cpu["value"] == "example-cpu-1"
    line_no = int(cpu["source"].rsplit(":L", 1)[1])
    assert cpu["source"].startswith(f"vault:Projects/Server-Groups.md#{ALPHA}:L")
    assert "example-cpu-1" in lines[line_no - 1]
    assert any(p["field"] == "interface.mac" for p in alpha)
    assert all(set(p) == {"id", "host", "field", "value", "source", "confidence"} for p in doc["proposals"])


def test_a_heading_with_free_text_after_the_host_name_still_anchors(tmp_path):
    """T23-FFIX-3: real headings read `### <host> (<free text>)`."""
    text = "# T\n\n### mr-alpha-server (example lab box)\n\n- **Role:** example role\n- see [[Lab Notes]]\n"
    doc = notes.extract(text, "Projects/Server-Groups.md")
    fields = {(p["host"], p["field"], p["value"]) for p in doc["proposals"]}
    assert (ALPHA, "role", "example role") in fields
    assert (ALPHA, "doc_link", "Lab Notes") in fields


def test_extract_notes_cli_and_ingest_dry_run_write_nothing(api, tmp_path):
    url, _admin = api
    vault = tmp_path / "Server-Groups.md"
    shutil.copy(FIX / "Server-Groups.md", vault)
    out_file = tmp_path / "proposals.json"
    code, _out, err = _run(tmp_path, url, ["extract-notes", "--vault", str(vault), "--out", str(out_file)])
    assert code == 0, err
    assert json.loads(out_file.read_text(encoding="utf-8"))["proposals"]
    before = _host(url, ALPHA)
    code, out, err = _run(tmp_path, url, ["ingest", str(out_file), "--dry-run"])
    assert code == 0, err
    assert "dry-run" in out and _host(url, ALPHA) == before


def _proposals(tmp: Path, items: list[dict]) -> Path:
    path = tmp / "proposals.json"
    path.write_text(json.dumps({"format": "msm-proposals/1", "proposals": items}), encoding="utf-8")
    return path


def _proposal(pid: str, field: str, value, host: str = ALPHA) -> dict:
    src = f"vault:Projects/Server-Groups.md#{host}:L14"
    return {"id": pid, "host": host, "field": field, "value": value, "source": src, "confidence": "high"}


def test_ingest_writes_selected_proposals_with_their_sources(api, tmp_path):
    url, _admin = api
    path = _proposals(
        tmp_path,
        [
            _proposal("p1", "role", "example role"),
            _proposal("p2", "hardware.cpu", "example-cpu-9"),
            _proposal("p3", "attributes.rack", "example-rack"),
        ],
    )
    code, _out, err = _run(tmp_path, url, ["ingest", str(path), "--select", "p1", "p2"])
    assert code == 0, err
    host = _host(url, ALPHA)
    assert host["role"] == "example role" and host["sources"]["role"]["kind"] == "notes"
    assert (
        host["hardware"]["cpu"] == "example-cpu-9" and host["hardware"]["sources"]["cpu"]["kind"] == "notes"
    )
    assert "rack" not in host["attributes"]  # not selected


def test_a_secret_shaped_proposal_is_rejected(api, tmp_path):
    url, _admin = api
    path = _proposals(
        tmp_path,
        [_proposal("p1", "attributes.token", "ghp_" + "Ab1" * 12), _proposal("p2", "role", "example")],
    )
    before = _host(url, ALPHA)
    code, out, err = _run(tmp_path, url, ["ingest", str(path)])
    assert code == 1
    assert "rejected p1" in out + err and "ghp_" not in out + err
    assert _host(url, ALPHA) == before  # nothing written while a proposal is rejected


# ---------------------------------------------------------------- B12-F1 (write paths T38 shares)


def test_b12_f1_set_attribute_null_removes_the_key(api, tmp_path):
    url, _admin = api
    src = "--source=owner:2026-12-09"
    assert _run(tmp_path, url, ["set", ALPHA, "attributes.rack=example-rack", src])[0] == 0
    code, _out, err = _run(tmp_path, url, ["set", ALPHA, "attributes.rack=null", src])
    assert code == 0, err
    assert "rack" not in _host(url, ALPHA)["attributes"]


def test_b12_f1_service_set_port_null_drops_the_source_of_the_cleared_key(api, tmp_path):
    url, _admin = api
    svc = "mr-beta-server-llm-endpoint"
    code, _out, err = _run(
        tmp_path, url, ["service", "set", svc, "port=null", "--source", "owner:2026-12-09"]
    )
    assert code == 0, err
    got = _http(url, "GET", f"/services/{svc}")
    assert got["port"] is None and "port" not in (got.get("sources") or {})


# ---------------------------------------------------------------- B16:s1 real script output, atomic write


def _fake_ip(tmp: Path, ifname: str) -> Path:
    """An `ip` that answers `ip -o [-4] addr show dev IF` like iproute2: ADDRESS/PREFIX in field 4 (the device
    is the last argument; P2-D7 R5: host-survey.sh reads every address family)."""
    bin_dir = tmp / "ipbin"
    bin_dir.mkdir()
    script = bin_dir / "ip"
    script.write_text(
        "#!/bin/sh\n"
        'for a in "$@"; do dev=$a; done\n'
        'case "$dev" in\n'
        "  lo) echo '1: lo    inet 127.0.0.1/8 scope host lo\\       valid_lft forever' ;;\n"
        f"  {ifname}) echo '2: {ifname}    inet 192.0.2.30/24 brd 192.0.2.255 scope global {ifname}' ;;\n"
        "esac\n",
        encoding="utf-8",
    )
    script.chmod(0o500)
    return bin_dir


def _first_real_interface() -> str | None:
    names = sorted(os.listdir("/sys/class/net")) if os.path.isdir("/sys/class/net") else []
    return next((n for n in names if n != "lo" and not n.startswith(survey.VIRTUAL_PREFIXES)), None)


def test_survey_ingest_of_a_real_host_survey_run(api, tmp_path):
    """B16:s1: host-survey.sh output (run here, iproute2-shaped `ip`) -> parse -> plan -> API."""
    from subproc import REPO, run_tool

    ifname = _first_real_interface()
    if ifname is None:
        pytest.skip("no network interface in /sys/class/net")
    url, _admin = api
    for d in ("home", "t", "scripts"):
        (tmp_path / d).mkdir()
    copy = tmp_path / "scripts" / "host-survey.sh"
    shutil.copy(REPO / "survey" / "host-survey.sh", copy)
    copy.chmod(0o500)
    env = {"HOME": str(tmp_path / "home"), "TMPDIR": str(tmp_path / "t")}
    env["PATH"] = f"{_fake_ip(tmp_path, ifname)}:{os.environ.get('PATH', os.defpath)}"
    res = run_tool("stub", [str(copy)], env, tmp_path, cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    lines = [json.loads(x) for x in res.stdout.splitlines()]
    assert any(d["kind"] == "interface" and d["facts"]["ip"] == "192.0.2.30/24" for d in lines)
    assert any(d["kind"] == "interface" and d["facts"]["ifname"] == "lo" for d in lines)
    path = tmp_path / "real-survey.jsonl"
    path.write_text("".join(json.dumps({**d, "host": GAMMA}) + "\n" for d in lines), encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path)])
    assert code == 0, out + err
    host = _host(url, GAMMA)
    assert [(n["ip"], n["ifname"]) for n in host["interfaces"]] == [("192.0.2.30", ifname)]
    assert host["os"]["sources"]["kernel"]["kind"] == "survey" and host["storage"]
    assert "127.0.0.1" not in out + err


def test_survey_ingest_of_sub_mib_and_zero_size_filesystems(api, tmp_path):
    """host-survey.sh with a stubbed df (0 KiB, 512 KiB, 1 GiB, 1 GiB + 1 KiB): the ingest accepts the file
    whatever the runner mounts; the 0-KiB volume has no size, the 512-KiB one 1 MiB, partial MiB round up."""
    from subproc import REPO, run_tool
    from test_survey_scripts import fake_df

    url, _admin = api
    for d in ("home", "t", "scripts"):
        (tmp_path / d).mkdir()
    copy = tmp_path / "scripts" / "host-survey.sh"
    shutil.copy(REPO / "survey" / "host-survey.sh", copy)
    copy.chmod(0o500)
    ip_bin = _fake_ip(tmp_path, _first_real_interface() or "example0")
    env = {"HOME": str(tmp_path / "home"), "TMPDIR": str(tmp_path / "t")}
    env["PATH"] = f"{fake_df(tmp_path)}:{ip_bin}:{os.environ.get('PATH', os.defpath)}"
    res = run_tool("stub", [str(copy)], env, tmp_path, cwd=tmp_path)
    assert res.returncode == 0, res.stderr
    lines = [json.loads(x) for x in res.stdout.splitlines()]
    path = tmp_path / "df-survey.jsonl"
    path.write_text("".join(json.dumps({**d, "host": GAMMA}) + "\n" for d in lines), encoding="utf-8")
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path)])
    assert code == 0, out + err
    vols = {v["mount"]: v for v in _host(url, GAMMA)["storage"]}
    mib = 1024 * 1024
    zero = vols["/mnt/example-zero"]
    assert zero["fs"] == "efivarfs" and zero.get("size_bytes") is None
    assert vols["/mnt/example-half"]["size_bytes"] == 1 * mib
    assert vols["/mnt/example-gib"]["size_bytes"] == 1024 * mib
    assert vols["/mnt/example-gib-plus"]["size_bytes"] == 1025 * mib


def test_the_facts_route_writes_facts_and_interfaces_in_one_transaction(api):
    """B16:s1: a refused interface list leaves the hardware / os / storage of the same request unwritten."""
    url, _admin = api
    before = _host(url, GAMMA)
    body = {
        "hardware": {"cpu": "example-cpu-7"},
        "storage": [{"mount": "/srv/example", "fs": "ext4"}],
        "interfaces": [{"ip": "192.0.2.300", "is_primary": True}],
    }
    with pytest.raises(Exception, match="422"):
        _http(url, "PUT", f"/hosts/{GAMMA}/facts", body)
    assert _host(url, GAMMA) == before
    body["interfaces"] = [{"ip": "192.0.2.30", "is_primary": True, "ifname": "eth0"}]
    got = _http(url, "PUT", f"/hosts/{GAMMA}/facts", body)
    assert got["hardware"]["cpu"] == "example-cpu-7" and got["interfaces"][0]["ifname"] == "eth0"


def test_survey_ingest_sends_one_write(api, tmp_path, monkeypatch):
    """B16:s1: facts and interfaces go out in ONE request (PUT .../facts), never a PUT then a PATCH."""
    from msm_inventory import client as api_client

    url, _admin = api
    calls = []
    real = api_client.Client.request

    def spy(self, method, path, body=None, *a, **kw):
        calls.append((method, path))
        return real(self, method, path, body, *a, **kw)

    monkeypatch.setattr(api_client.Client, "request", spy)
    code, _out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(_survey(tmp_path))])
    assert code == 0, err
    writes = [c for c in calls if c[0] != "GET"]
    assert writes[0] == ("PUT", f"/hosts/{GAMMA}/facts")
    assert not [c for c in writes if c[1] == f"/hosts/{GAMMA}"]


# ---------------------------------------------------------------- B16:s2 strict survey parsing


def _line(kind, facts, at="2026-01-08T12:00:00Z", host=GAMMA) -> str:
    return json.dumps({"format": survey.FORMAT, "host": host, "at": at, "kind": kind, "facts": facts})


OS_LINE = _line("os", {"os_name": "Debian"})


@pytest.mark.parametrize(
    "bad",
    [
        _line("storage", {"mount": "/srv/\x1b[2Jforged", "fs": "ext4"}),
        _line("storage", {"mount": ["/a"], "fs": "ext4"}),
        _line("interface", {"ifname": "eth0\nsurvey-ingest x: 9 written", "ip": "192.0.2.9/24"}),
        _line("interface", {"ifname": "eth0", "ip": "192.0.2.999/24"}),
        _line("interface", {"ifname": "eth0", "ip": "192.0.2.9/24", "mac": "not-a-mac"}),
        _line("hardware", {"cpu_cores": "four"}),
        _line("hardware", {"cpu": "ghp_" + "Ab1" * 12}),
        _line("hardware", ["not", "an", "object"]),
        _line("os", {"os_name": "Debian"}, at="9999-99-99T99:99:99Z"),
        _line("os", {"os_name": "Debian"}, at="2999-01-01T00:00:00Z"),
        _line("hardware", {"cpu": json.loads("[" * 2000 + "]" * 2000)}),
    ],
)
def test_a_survey_line_that_breaks_a_rule_refuses_the_file_by_line_number(bad):
    with pytest.raises(survey.SurveyError) as exc:
        survey.parse(OS_LINE + "\n" + bad + "\n", GAMMA)
    assert str(exc.value).startswith("line 2:")
    assert "\x1b" not in str(exc.value) and "ghp_" not in str(exc.value)


def test_an_unknown_kind_is_counted_never_printed(api, tmp_path):
    url, _admin = api
    path = tmp_path / "s.jsonl"
    nic = _line("interface", {"ifname": "eth0", "ip": "192.0.2.30/24"})  # P2-D7 B1: the identity proof
    path.write_text(
        OS_LINE + "\n" + nic + "\n" + _line("\x1b[2Jforged", {}) + "\n" + _line(["x"], {}) + "\n",
        encoding="utf-8",
    )
    parsed = survey.parse(path.read_text(encoding="utf-8"), GAMMA)
    assert parsed.other == {"unknown": 2}
    code, out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path), "--dry-run"])
    assert code == 0, err
    assert "\x1b" not in out + err and "unknown=2" in out


def test_an_oversized_survey_file_is_refused(api, tmp_path):
    url, _admin = api
    path = tmp_path / "big.jsonl"
    path.write_text((OS_LINE + "\n") * (survey.MAX_BYTES // len(OS_LINE) + 2), encoding="utf-8")
    code, _out, err = _run(tmp_path, url, ["survey-ingest", GAMMA, str(path)])
    assert code == 2 and "larger than" in err
    many = "".join(
        _line("storage", {"mount": f"/m{i}", "fs": "ext4"}) + "\n" for i in range(survey.MAX_ITEMS + 1)
    )
    with pytest.raises(survey.SurveyError, match="more than"):
        survey.parse(many, GAMMA)
    with pytest.raises(survey.SurveyError, match="line 1: longer than"):
        survey.parse(_line("os", {"os_name": "x" * survey.MAX_LINE}), GAMMA)


# ---------------------------------------------------------------- B16:n1 notes never copy credentials

SECRET_NOTES = """# Servers

### mr-alpha-server (example lab box)

- **Role:** example role
- **Sudo password:** example-sudo-word-1
- **Notes:** token ghp_{ghp}
- see [[ghp_{ghp}]]

| Key | Value |
|-----|-------|
| Rack | example-rack |
| Root password | example-root-word-2 |
| API key | example-api-word-3 |
""".replace("{ghp}", "Ab1" * 12)
SECRET_VALUES = ("example-sudo-word-1", "example-root-word-2", "example-api-word-3", "ghp_")


def test_extract_notes_skips_secret_named_and_secret_shaped_lines():
    doc = notes.extract(SECRET_NOTES, "Projects/Server-Groups.md")
    text = json.dumps(doc)
    assert not any(v in text for v in SECRET_VALUES)
    fields = {(p["field"], p["value"]) for p in doc["proposals"]}
    assert ("role", "example role") in fields and ("attributes.rack", "example-rack") in fields
    assert doc.pop("skipped") == [6, 7, 8, 13, 14]  # line numbers only


def test_extract_notes_cli_prints_line_numbers_of_skipped_lines_never_values(tmp_path):
    vault = tmp_path / "Server-Groups.md"
    vault.write_text(SECRET_NOTES, encoding="utf-8")
    out_file = tmp_path / "proposals.json"
    code, out, err = _run(
        tmp_path, dead_url(), ["extract-notes", "--vault", str(vault), "--out", str(out_file)]
    )
    assert code == 0, err
    written = out_file.read_text(encoding="utf-8")
    assert not any(v in written + out + err for v in SECRET_VALUES)
    assert "skipped 5 secret-looking line(s)" in out and "L6" in out and "L14" in out
    assert "skipped" not in json.loads(written)


@pytest.mark.parametrize("field", ["attributes.password", "attributes.root_password", "attributes.api_key"])
def test_ingest_rejects_a_secret_named_field_without_printing_its_value(tmp_path, field):
    path = _proposals(tmp_path, [_proposal("p1", field, "example-short-word"), _proposal("p2", "role", "x")])
    code, out, err = _run(tmp_path, dead_url(), ["ingest", str(path), "--dry-run"])
    assert code == 1
    assert "rejected p1: secret-named field" in out + err
    assert "example-short-word" not in out + err and "p2 " not in out


def test_ingest_never_echoes_an_id_or_host_that_is_not_plain(tmp_path):
    bad = _proposal("ghp_" + "Ab1" * 12, "attributes.rack", "example-rack")
    esc = _proposal("p2", "role", "x", host="\x1b[2Jmr-alpha-server")
    code, out, err = _run(
        tmp_path, dead_url(), ["ingest", str(_proposals(tmp_path, [bad, esc])), "--dry-run"]
    )
    assert code == 1
    assert "ghp_" not in out + err and "\x1b" not in out + err
    assert "rejected #1:" in out and "rejected p2: host" in out


@pytest.mark.parametrize("key", ["\x1b[2Jrack", "Rack", "rack.slot", "a" * 65, "rack slot"])
def test_b18_s1_an_attribute_key_must_be_a_plain_snake_case_word(tmp_path, key):
    """B18:s1 (3): `attributes.<key>` is printed in the dry-run - only [a-z0-9_]{1,64} keys are accepted."""
    path = _proposals(tmp_path, [_proposal("p1", "attributes." + key, "example-rack")])
    code, out, err = _run(tmp_path, dead_url(), ["ingest", str(path), "--dry-run"])
    assert code == 1 and "rejected p1: unknown field" in out + err
    assert "\x1b" not in out + err and key not in out + err


@pytest.mark.parametrize(
    "ifname", ["tun0", "tap1", "wg0", "tailscale0", "zt5u4y", "cilium_host", "nodelocaldns"]
)
def test_b18_s1_vpn_and_overlay_interfaces_are_not_facts(ifname):
    """B18:s1 (1): VPN / overlay interfaces carry an address but are no NIC of the host."""
    other: dict = {}
    assert survey._nic(1, {"ifname": ifname, "ip": "198.51.100.7"}, other) is None
    assert other == {"virtual-interface": 1}


# ---------------------------------------------------------------- B16:p1 documented fields = accepted fields


def test_every_documented_proposal_field_is_accepted_and_the_lists_agree():
    from msm_inventory.commands import ingest as ingest_cmd

    doc = (Path(__file__).resolve().parents[1] / "docs" / "population.md").read_text(encoding="utf-8")
    block = doc.split("<!-- fields:begin -->", 1)[1].split("<!-- fields:end -->", 1)[0]
    documented = set(re.findall(r"`([a-z_]+(?:\.[a-z_<>]+)?)`", block))
    assert documented == set(ingest_cmd.PROPOSAL_FIELDS) | {"attributes.<key>"}
    for fld in ingest_cmd.PROPOSAL_FIELDS:
        value = "true" if fld == "is_container_host" else ("4" if fld in ingest_cmd.INT_FACTS else "x-1")
        if fld == "interface.mac":
            value = "00:00:5e:00:53:10"
        assert ingest_cmd._problem(_proposal("p1", fld, value)) is None, fld


def test_ingest_writes_every_hardware_and_os_column_and_a_boolean(api, tmp_path):
    url, _admin = api
    items = [
        _proposal("p1", "hardware.cpu_cores", "8"),
        _proposal("p2", "hardware.vendor", "example-vendor"),
        _proposal("p3", "os.os_version", "13"),
        _proposal("p4", "is_container_host", "yes"),
    ]
    code, _out, err = _run(tmp_path, url, ["ingest", str(_proposals(tmp_path, items))])
    assert code == 0, err
    host = _host(url, ALPHA)
    assert host["hardware"]["cpu_cores"] == 8 and host["hardware"]["vendor"] == "example-vendor"
    assert host["os"]["os_version"] == "13" and host["is_container_host"] is True


def test_b16_n2_notes_patterns_stay_fast_on_worst_case_lines():
    import time

    head = "### mr-alpha-server\n"
    for line in (
        "- **Key:** " + " " * 3900 + "x",
        "[[" * 1990,
        "[[a|" * 990,
        "- **K:** " + "x" * 10000,  # longer than MAX_LINE: skipped, never matched
    ):
        start = time.perf_counter()
        notes.extract(head + line + "\n", "Projects/Server-Groups.md", known={ALPHA})
        assert time.perf_counter() - start < 0.2, line[:20]
