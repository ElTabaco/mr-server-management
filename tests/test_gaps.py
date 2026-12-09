"""T36: provenance plumbing + gap report (plan 1.9, A2, s3).

sources.py: the --source string schema (KIND:REF -> {kind, ref, at}; prefixes vault/skill -> notes). gaps.py:
per host the missing entity_type.required_facts (the reporting.gaps rule) and the set values without a source;
GET /v1/gaps and `inventory gaps [--host H] [--json]` (exit 1 with gaps, 0 without) give the same list.
"""

import io
import json

import dbseed
import factories as f
import pytest
from cli_fixtures import EXPECTED, RO, RW, running_api
from test_api_core import bearer, make_client

from msm_inventory import cli, gaps, sources

APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}


# ---------------------------------------------------------------- sources.py


@pytest.mark.parametrize(
    ("text", "kind"),
    [
        ("owner:2026-02-01", "owner"),
        ("vault:Projects/Server-Groups.md#Compute:L12", "notes"),
        ("skill:server-godfather/references/hosts.md#beta", "notes"),
        ("notes:docs/population.md#L3", "notes"),
        ("survey:mr-beta-server@2026-02-01T10:00:00Z", "survey"),
        ("import:ssh_config", "import"),
        ("api:PATCH /v1/hosts/x:abc", "api"),
        ("derived:lanes", "derived"),
    ],
)
def test_a_source_string_parses_to_kind_ref_and_at(text, kind):
    src = sources.parse(text, at="2026-03-01T00:00:00Z")
    assert src == {"kind": kind, "ref": text, "at": "2026-03-01T00:00:00Z"}


@pytest.mark.parametrize(
    "text",
    [
        "",
        "owner",
        "owner:",
        "nokind:x",
        "survey:mr-beta-server",  # no @UTC
        "import:not-an-artifact",
        "owner:x\ny",
        "owner:" + "x" * 600,
        "vault:no-anchor",
    ],
)
def test_a_bad_source_string_is_refused(text):
    with pytest.raises(sources.SourceError):
        sources.parse(text)


def test_parse_stamps_now_in_utc():
    assert sources.parse("owner:x")["at"].endswith("Z")


# ---------------------------------------------------------------- gaps.py (pure)


def _doc(**host) -> dict:
    h = {
        "name": "omega-box",
        "entity_type": "server",
        "role": None,
        "attributes": {},
        "sources": {},
        "hardware": None,
        "os": None,
        "interfaces": [],
        "storage": [],
        **host,
    }
    types = [
        {
            "name": "server",
            "required_facts": ["hardware.cpu", "os.kernel", "interface.mac", "storage>=1", "service.port"],
        }
    ]
    return {"entity_types": types, "hosts": [h]}


def test_missing_required_facts_are_listed_per_host():
    got = gaps.compute(_doc())
    assert [(g["host"], g["gap"], g["fact"]) for g in got] == [
        ("omega-box", "missing", "hardware.cpu"),
        ("omega-box", "missing", "interface.mac"),
        ("omega-box", "missing", "os.kernel"),
        ("omega-box", "missing", "storage>=1"),
    ]


def test_facts_from_columns_or_attributes_fill_the_profile():
    src = {"kind": "owner", "ref": "owner:x", "at": "2026-01-01T00:00:00Z"}
    doc = _doc(
        hardware={"cpu": None, "attributes": {"cpu": "x86"}, "sources": {"attributes.cpu": src}},
        os={"kernel": "6.1", "attributes": {}, "sources": {"kernel": src}},
        interfaces=[
            {"ifname": "eth0", "mac": None, "attributes": {}, "sources": {"ifname": src}},
            {
                "ifname": "eth1",
                "mac": "00:00:5e:00:53:01",
                "attributes": {},
                "sources": {"ifname": src, "mac": src},
            },
        ],
        storage=[{"device": "sda", "attributes": {}, "sources": {"device": src}}],
    )
    assert gaps.compute(doc) == []


def test_a_value_without_a_source_is_listed():
    doc = _doc(role="nas", attributes={"rack": "r1"}, is_container_host=True)
    doc["entity_types"][0]["required_facts"] = []
    got = {(g["gap"], g["fact"]) for g in gaps.compute(doc)}
    assert got == {
        ("unsourced", "role"),
        ("unsourced", "attributes.rack"),
        ("unsourced", "is_container_host"),
    }


# ---------------------------------------------------------------- API + CLI agree


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _cli(tmp, url, args, token=RO):
    cfg = tmp / "config.json"
    cfg.write_text(json.dumps({"state_dir": str(tmp / "state")}), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": token}
    out, err = io.StringIO(), io.StringIO()
    return cli.main(args, environ=env, out=out, err=err), out.getvalue(), err.getvalue()


def _api_gaps(url, host=None):
    import urllib.request

    q = f"?host={host}" if host else ""
    req = urllib.request.Request(f"{url}/v1/gaps{q}", headers={"Authorization": f"Bearer {RO}"})
    with urllib.request.build_opener(urllib.request.ProxyHandler({})).open(req, timeout=5) as resp:
        return json.loads(resp.read())


def test_api_gaps_equal_the_reporting_view_and_the_cli(api, tmp_path):
    url, admin = api
    body = _api_gaps(url)
    missing = sorted((g["host"], g["fact"]) for g in body["gaps"] if g["gap"] == "missing")
    view = sorted(admin.execute("SELECT host, fact FROM reporting.gaps").fetchall())
    assert missing == view and view  # the seeded fixture hosts lack hardware facts
    assert body["count"] == len(body["gaps"])
    code, out, err = _cli(tmp_path, url, ["gaps", "--json"])
    assert code == 1, err
    assert json.loads(out) == body
    code, out, _err = _cli(tmp_path, url, ["gaps"])
    assert code == 1 and "mr-beta-server" in out and "missing" in out


def test_unsourced_value_and_host_filter(api, tmp_path):
    url, admin = api
    admin.execute(
        "UPDATE host SET role = 'unsourced-role', sources = sources - 'role' WHERE name = 'mr-beta-server'"
    )
    body = _api_gaps(url, "mr-beta-server")
    assert {g["host"] for g in body["gaps"]} == {"mr-beta-server"}
    assert {"gap": "unsourced", "fact": "role"} in [{k: g[k] for k in ("gap", "fact")} for g in body["gaps"]]
    code, out, _err = _cli(tmp_path, url, ["gaps", "--host", "mr-beta-server", "--json"])
    assert code == 1 and json.loads(out) == body
    code, _out, _err = _cli(tmp_path, url, ["gaps", "--host", "no-such-box"])
    assert code == 1


def test_no_gaps_is_exit_0(api, tmp_path):
    url, admin = api
    admin.execute("UPDATE entity_type SET required_facts = '{}'")
    body = _api_gaps(url)
    unsourced = body["gaps"]
    assert all(g["gap"] == "unsourced" for g in unsourced)
    if unsourced:  # the fixture is fully sourced; this guards the exit-0 path below
        pytest.fail(f"fixture has unsourced values: {unsourced}")
    code, out, err = _cli(tmp_path, url, ["gaps"])
    assert code == 0, err
    assert "no gaps" in out


def test_unknown_host_is_404(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, EXPECTED)
        client = make_client(fresh_db, **APP_ROLE)
        try:
            assert client.get("/v1/gaps", params={"host": "nope"}, headers=bearer(RO)).status_code == 404
            assert client.get("/v1/gaps", headers=bearer(RW)).status_code == 200
            assert client.get("/v1/gaps").status_code == 401
        finally:
            client.app.state.db.close()


# ---------------------------------------------------------------- --source plumbing (CLI set)


def test_cli_set_accepts_every_schema_prefix_and_stores_its_kind(api, tmp_path):
    url, _ = api
    ref = "vault:Projects/Server-Groups.md#Compute:L12"
    code, _out, err = _cli(
        tmp_path, url, ["set", "mr-beta-server", "role=gpu-box", "--source", ref], token=RW
    )
    assert code == 0, err
    code, out, _err = _cli(tmp_path, url, ["get", "mr-beta-server"])
    host = json.loads(out)
    assert host["sources"]["role"]["kind"] == "notes" and host["sources"]["role"]["ref"] == ref
    code, _out, _err = _cli(
        tmp_path, url, ["set", "mr-beta-server", "role=x", "--source", "vault:x"], token=RW
    )
    assert code == 2
