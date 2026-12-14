"""T15B: OpenAPI dump after all routes (c2-a5). `python -m msm_api.dump_openapi` writes docs/openapi.json;
the committed file must equal a fresh dump (a stale file fails this suite), and every route of T09-T17 and
T36 is in it. The dump builds the app without a database connection.
"""

import json
from pathlib import Path

import pytest

from msm_api import dump_openapi

REPO = Path(__file__).resolve().parent.parent
DOC = REPO / "docs" / "openapi.json"

ROUTES = {
    ("get", "/v1/export"),
    ("get", "/v1/gaps"),
    ("get", "/v1/hosts"),
    ("post", "/v1/hosts"),
    ("get", "/v1/hosts/{name}"),
    ("put", "/v1/hosts/{name}"),
    ("patch", "/v1/hosts/{name}"),
    ("delete", "/v1/hosts/{name}"),
    ("post", "/v1/hosts/{name}/rename"),
    ("post", "/v1/hosts/{name}/lock/unlock"),
    ("post", "/v1/hosts/{name}/lock/relock"),
    ("post", "/v1/import/initial"),
    ("post", "/v1/import/diff"),
    ("get", "/v1/mentions"),
    ("get", "/v1/lock"),
    ("post", "/v1/lock/relock-all"),
    ("post", "/v1/lock/audit"),
    ("post", "/v1/lock/audit/known"),
    ("get", "/v1/llm-registry"),
    ("get", "/v1/llm/{record_name}"),
    ("put", "/v1/llm/{record_name}"),
    ("post", "/v1/llm"),
    ("get", "/v1/groups"),
    ("post", "/v1/groups"),
    ("get", "/v1/groups/{name}"),
    ("put", "/v1/groups/{name}"),
    ("delete", "/v1/groups/{name}"),
    ("get", "/v1/entity-types"),
    ("post", "/v1/entity-types"),
    ("get", "/v1/entity-types/{name}"),
    ("put", "/v1/entity-types/{name}"),
    ("delete", "/v1/entity-types/{name}"),
    ("get", "/v1/services"),
    ("post", "/v1/services"),
    ("get", "/v1/services/{name}"),
    ("put", "/v1/services/{name}"),
    ("delete", "/v1/services/{name}"),
    ("get", "/v1/doc-links"),
    ("post", "/v1/doc-links"),
    ("get", "/v1/doc-links/{link_id}"),
    ("put", "/v1/doc-links/{link_id}"),
    ("delete", "/v1/doc-links/{link_id}"),
    ("get", "/v1/events"),
    ("post", "/v1/events"),
    ("get", "/v1/events/{event_id}"),
    ("delete", "/v1/events/{event_id}"),
    ("get", "/v1/exceptions"),
    ("post", "/v1/exceptions"),
    ("get", "/v1/exceptions/{exc_id}"),
    ("put", "/v1/exceptions/{exc_id}"),
    ("delete", "/v1/exceptions/{exc_id}"),
    ("get", "/v1/settings"),
    ("get", "/v1/settings/{key}"),
    ("put", "/v1/settings/{key}"),
    ("get", "/v1/artifact-texts"),
    ("get", "/v1/artifact-texts/{slot_id}"),
    ("put", "/v1/artifact-texts/{slot_id}"),
    ("post", "/v1/migration/unswitch"),
    ("patch", "/v1/hosts/{name}/vault-row"),
    ("put", "/v1/hosts/{name}/artifacts/{artifact}"),
}


def test_the_committed_openapi_json_equals_a_fresh_dump():
    assert DOC.read_text(encoding="utf-8") == dump_openapi.render(), (
        "docs/openapi.json is stale: run python -m msm_api.dump_openapi"
    )


def test_a_planted_change_is_reported_stale(tmp_path, capsys):
    copy = tmp_path / "openapi.json"
    copy.write_text(dump_openapi.render(), encoding="utf-8")
    assert dump_openapi.main(["--check", str(copy)]) == 0
    doc = json.loads(copy.read_text(encoding="utf-8"))
    doc["paths"]["/v1/export"]["get"]["summary"] = "planted"
    copy.write_text(json.dumps(doc, indent=2) + "\n", encoding="utf-8")
    assert dump_openapi.main(["--check", str(copy)]) == 1
    assert "stale" in capsys.readouterr().err
    copy.unlink()
    assert dump_openapi.main(["--check", str(copy)]) == 1


def test_every_route_is_in_the_document():
    doc = json.loads(dump_openapi.render())
    present = {(m, p) for p, ops in doc["paths"].items() for m in ops}
    assert present >= ROUTES, sorted(ROUTES - present)
    assert not [p for p in doc["paths"] if p in ("/metrics", "/health", "/healthz")]


def test_dump_writes_the_file_and_is_stable(tmp_path):
    out = tmp_path / "openapi.json"
    assert dump_openapi.main(["--out", str(out)]) == 0
    first = out.read_bytes()
    assert dump_openapi.main(["--out", str(out)]) == 0
    assert out.read_bytes() == first and first.endswith(b"\n")


def test_the_dump_needs_no_database(monkeypatch):
    import psycopg

    def refuse(*_a, **_k):
        raise AssertionError("the dump must not connect")

    monkeypatch.setattr(psycopg, "connect", refuse)
    assert json.loads(dump_openapi.render())["openapi"].startswith("3.")


@pytest.mark.parametrize("args", [["--out"], ["--bogus"], ["--out", "a", "--check", "b"]])
def test_usage_errors_are_exit_2(args):
    assert dump_openapi.main(args) == 2
