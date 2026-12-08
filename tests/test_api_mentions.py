"""T14A: GET /v1/mentions?term= (rw) - msm_find_mentions over the host's tokens (name, aliases, IPs) plus the
lock-exception lane links of msm_inventory.lanes (the single lane implementation). The API runs as msm_app."""

import json
import re
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, RW, bearer, make_client

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}
SRC = Path(__file__).resolve().parents[1] / "src" / "msm_api"


@pytest.fixture(scope="module")
def env(pg_server):
    """One seeded database (mentions is read-only) + a service whose URL names delta through an alias."""
    dsn = pg_server.create_db()
    try:
        with f.migrated(dsn) as admin:
            dbseed.seed(admin, EXPECTED)
            f.service(admin, "example-api", endpoint_url="http://delta-server:8080/api")
            f.event(admin, None, kind="note", detail={"text": "moved mr-delta-server to rack 2"})
            client = make_client(dsn, **APP_ROLE)
            try:
                yield client, admin
            finally:
                client.app.state.db.close()
    finally:
        pg_server.drop_db(dsn)


def _mentions(client, term, token=RW):
    return client.get("/v1/mentions", params={"term": term}, headers=bearer(token))


def _by(rows, **match):
    return [r for r in rows if all(r.get(k) == v for k, v in match.items())]


def test_mentions_of_a_host_list_lanes_artifacts_and_the_service_url_with_kinds(env):
    client, _ = env
    r = _mentions(client, "mr-delta-server")
    assert r.status_code == 200, r.text
    rows = r.json()
    lanes = {(x["exception"], x["lane"]) for x in _by(rows, table="lock_exception_lane")}
    assert lanes == {("example-review", "fallback"), ("example-inference", "main")}
    assert all(x["kind"] == "structured" for x in _by(rows, table="lock_exception_lane"))
    fallback = _by(rows, table="lock_exception_lane", lane="fallback")[0]
    assert fallback["keys"] == ["fallback_for_review", "fallback_url", "fallback_model"]
    arts = _by(rows, table="artifact_entry", field="names")
    assert arts and all(x["kind"] == "structured" for x in arts)
    svc = _by(rows, table="service", field="endpoint_url")
    assert len(svc) == 1 and svc[0]["kind"] == "structured" and svc[0]["term"] == "delta-server"
    assert {x["kind"] for x in _by(rows, table="event")} == {"history"}
    assert {x["kind"] for x in _by(rows, table="lock_exception", field="fields")} == {"structured"}
    assert all(set(x) >= {"table", "row", "field", "kind", "term", "own"} for x in rows)


def test_an_alias_term_resolves_to_the_host_and_url_only_links_count(env):
    client, _ = env
    by_alias = _mentions(client, "delta-server").json()
    assert {(x["exception"], x["lane"]) for x in _by(by_alias, table="lock_exception_lane")} == {
        ("example-review", "fallback"),
        ("example-inference", "main"),
    }
    # fallback_url names delta only through the alias inside a URL host part
    url = [x for x in by_alias if x["table"] == "lock_exception" and x["term"] == "delta-server"]
    assert url and url[0]["row"] == "example-review"


def test_ip_mentions_are_listed_with_the_ip_as_term(env):
    client, _ = env
    rows = _mentions(client, "mr-delta-server").json()
    ip_rows = _by(rows, term="192.0.2.21")
    assert {(x["table"], x["field"]) for x in ip_rows} >= {
        ("network_interface", "ip"),
        ("ssh_host_option", "value"),
        ("lock_exception", "fields"),
    }
    assert _mentions(client, "192.0.2.21").status_code == 200
    assert _by(_mentions(client, "192.0.2.21").json(), table="lock_exception", row="example-inference")


def test_own_rows_are_flagged(env):
    client, _ = env
    rows = _mentions(client, "mr-delta-server").json()
    assert _by(rows, table="host", field="name")[0]["own"] is True
    assert _by(rows, table="lock_exception", row="example-review")[0]["own"] is False


def test_unknown_term_lists_nothing_and_blank_is_422_and_ro_is_403(env):
    client, _ = env
    assert _mentions(client, "mr-omega-nas").json() == []
    assert _mentions(client, "  ").status_code == 422
    assert client.get("/v1/mentions", headers=bearer(RW)).status_code == 422
    assert _mentions(client, "mr-delta-server", token=RO).status_code == 403


def test_no_lane_code_in_msm_api():
    lane_markers = re.compile(r"_for_review|LANE_SUFFIXES|def lane_of|def linked_host|urlsplit")
    offenders = [p.name for p in SRC.rglob("*.py") if lane_markers.search(p.read_text(encoding="utf-8"))]
    assert offenders == []
    assert "from msm_inventory import lanes" in (SRC / "mentions.py").read_text(encoding="utf-8")
