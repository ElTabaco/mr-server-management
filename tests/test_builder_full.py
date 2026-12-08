"""T24B: builder part B2 - LLM records (llm_record.split via parsers/llm_registry) with hardware/os and
events, LLM endpoint services, artifact texts, sources.

The full build equals expected_snapshot.json exactly."""

import json
from pathlib import Path

import pytest

from msm_inventory import builder, snapshot
from msm_inventory.parsers import llm_registry, lock_audit, lock_registry, server_groups, ssh_config, ssh_sudo

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED_TEXT = (FIX / "expected_snapshot.json").read_text(encoding="utf-8")
EXPECTED = json.loads(EXPECTED_TEXT)
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
PARSERS = {
    "lock_registry": ("registry.yaml", lock_registry.parse),
    "lock_audit": ("audit.log", lock_audit.parse),
    "ssh_config": ("ssh_config", ssh_config.parse),
    "ssh_sudo": ("ssh-sudo", ssh_sudo.parse),
    "llm_registry": ("servers.yaml", llm_registry.parse),
    "server_groups": ("Server-Groups.md", server_groups.parse),
}


def _text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def _sources(**replace) -> builder.Sources:
    texts = {k: _text(f) for k, (f, _) in PARSERS.items()} | replace
    parsed = {k: (PARSERS[k][1](v) if v is not None else None) for k, v in texts.items()}
    return builder.Sources(**parsed, import_at=DATASET["import_at"])


def _render(doc: dict) -> str:
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def _host(doc: dict, name: str) -> dict:
    return next(h for h in doc["hosts"] if h["name"] == name)


# ---------------------------------------------------------------- golden


def test_full_build_of_the_fixtures_equals_the_expected_snapshot_exactly():
    doc, report = builder.build(_sources())
    assert doc == EXPECTED
    # canonical bytes (key order inside an object carries no meaning in msm-snapshot/2)
    assert json.dumps(doc, sort_keys=True, ensure_ascii=False) == json.dumps(
        json.loads(EXPECTED_TEXT), sort_keys=True, ensure_ascii=False
    )
    assert report.conflicts == []
    assert snapshot.validate(doc) == []


def test_two_builds_are_byte_equal():
    assert _render(builder.build(_sources())[0]) == _render(builder.build(_sources())[0])


# ---------------------------------------------------------------- LLM records


def test_llm_records_attach_by_record_name_or_alias_and_keep_file_order():
    doc, _ = builder.build(_sources())
    beta, delta = _host(doc, "mr-beta-server"), _host(doc, "mr-delta-server")
    assert (beta["llm"]["record_name"], beta["llm"]["sort_order"]) == ("mr-beta-server", 10)
    assert (delta["llm"]["record_name"], delta["llm"]["sort_order"]) == ("delta-server", 20)  # alias key
    assert beta["llm"]["revision"] == 1 and beta["llm"]["checklist"]["model_loaded"] is True
    assert _host(doc, "mr-alpha-server")["llm"] is None


def test_llm_hardware_os_and_events_are_sourced_from_the_llm_registry():
    doc, _ = builder.build(_sources())
    beta = _host(doc, "mr-beta-server")
    assert beta["hardware"]["cpu"] == "example-cpu-2"
    assert {s["ref"] for s in beta["hardware"]["sources"].values()} == {"import:llm_registry"}
    assert set(beta["os"]["sources"]) == {"os_name", "os_version", "kernel"}
    assert [(e["action"], e["source"]) for e in beta["events"]] == [
        ("deploy", "import:llm_registry"),
        ("tune", "import:llm_registry"),
    ]
    delta = _host(doc, "mr-delta-server")
    assert delta["hardware"] is None and delta["os"] is None  # no hardware/os section in its record


def test_a_record_naming_no_known_host_adds_a_host_named_by_its_key():
    extra = (
        _text("servers.yaml") + "  mr-omega-server:\n    server:\n      host: 192.0.2.60\n    state: idle\n"
    )
    doc, _ = builder.build(_sources(llm_registry=extra), partial=True)
    omega = _host(doc, "mr-omega-server")
    assert omega["llm"]["record_name"] == "mr-omega-server"
    assert omega["interfaces"][0]["ip"] == "192.0.2.60"
    assert omega["interfaces"][0]["sources"]["ip"]["ref"] == "import:llm_registry"


def test_a_record_whose_server_host_differs_is_an_ip_conflict():
    changed = _text("servers.yaml").replace("host: 192.0.2.21", "host: 192.0.2.99")
    _, report = builder.build(_sources(llm_registry=changed))
    conflict = next(c for c in report.conflicts if c.field == "hosts.mr-delta-server.ip")
    assert conflict.sources["llm_registry"] == "192.0.2.99" and conflict.chosen == "192.0.2.21"


def test_two_records_for_one_host_are_refused():
    twin = _text("servers.yaml") + "  mr-beta:\n    server:\n      host: 192.0.2.20\n    state: idle\n"
    with pytest.raises(builder.BuildError, match="two LLM records"):
        builder.build(_sources(llm_registry=twin))


# ---------------------------------------------------------------- services, texts, non-import facts


def test_an_llm_endpoint_becomes_a_service_of_its_host():
    doc, _ = builder.build(_sources())
    assert [s["name"] for s in doc["services"]] == ["mr-beta-server-llm-endpoint"]
    svc = doc["services"][0]
    assert (svc["host"], svc["kind"], svc["endpoint_url"], svc["port"], svc["protocol"], svc["status"]) == (
        "mr-beta-server",
        "llm-endpoint",
        "http://192.0.2.20:8080/v1",
        8080,
        "http",
        None,
    )
    assert set(svc["sources"]) == {"endpoint_url", "port", "protocol"}


def test_artifact_texts_of_every_source_equal_the_expected_snapshot():
    doc, _ = builder.build(_sources())
    assert doc["artifact_texts"] == EXPECTED["artifact_texts"]


def test_entity_types_and_notes_services_are_not_import_facts():
    doc, _ = builder.build(_sources())
    assert doc["entity_types"] == []
    assert "example-api" not in [s["name"] for s in doc["services"]]


def test_a_full_build_needs_the_llm_registry():
    with pytest.raises(builder.BuildError, match="llm_registry"):
        builder.build(_sources(llm_registry=None))
    doc, _ = builder.build(_sources(llm_registry=None), partial=True)
    assert all(h["llm"] is None for h in doc["hosts"]) and doc["services"] == []
