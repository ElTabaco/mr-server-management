"""T38: survey ingest + notes extraction / ingest (plan 1.9, A2, s3, c2-e5; coder notes B12-F1, B12-F2,
T23-FFIX-3).

    inventory survey-ingest HOST FILE [--dry-run] [--prefer survey]
    inventory extract-notes --vault F [--skills DIR] --out proposals.json
    inventory ingest proposals.json [--dry-run] [--select ID ...]

Every file is a tmp copy of the T58B fixtures; the API runs on a seeded test database.
"""

import io
import json
import shutil
from pathlib import Path

import pytest
from cli_fixtures import RW, running_api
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
        "memory_mb": 8192,
        "arch": "x86_64",
    }
    assert parsed.facts["os"]["os_name"] == "Debian" and parsed.facts["os"]["kernel"] == "6.12.0-example"
    assert parsed.facts["interfaces"] == [{"ifname": "eth0", "ip": "192.0.2.30", "mac": "00:00:5e:00:53:30"}]
    assert parsed.ref == f"survey:{GAMMA}@2026-01-08T12:00:00Z"
    assert parsed.ignored == 0 and parsed.facts["storage"][0]["export_rule"] == "192.0.2.0/24(ro)"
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
    nic = next(n for n in host["interfaces"] if n["ip"] == "192.0.2.30")
    assert nic["mac"] == "00:00:5e:00:53:30" and nic["sources"]["mac"]["kind"] == "survey"
    assert "hardware.cpu" in out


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
