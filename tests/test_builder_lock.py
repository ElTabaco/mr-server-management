"""T24A: builder part B1 - initial lock states, lock exceptions + lanes, audit lines (plan 1.3, 1.4, 1.6)."""

import json
from pathlib import Path

import pytest

from msm_inventory import builder
from msm_inventory.parsers import llm_registry, lock_audit, lock_registry, server_groups, ssh_config, ssh_sudo

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))


def _text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def _sources(**replace) -> builder.Sources:
    texts = {
        "lock_registry": _text("registry.yaml"),
        "lock_audit": _text("audit.log"),
        "ssh_config": _text("ssh_config"),
        "ssh_sudo": _text("ssh-sudo"),
        "server_groups": _text("Server-Groups.md"),
        "llm_registry": _text("servers.yaml"),
    } | replace
    parsers = {
        "lock_registry": lock_registry.parse,
        "lock_audit": lock_audit.parse,
        "ssh_config": ssh_config.parse,
        "ssh_sudo": ssh_sudo.parse,
        "server_groups": server_groups.parse,
        "llm_registry": llm_registry.parse,
    }
    parsed = {k: (parsers[k](v) if v is not None else None) for k, v in texts.items()}
    return builder.Sources(**parsed, import_at=DATASET["import_at"])


def _host(doc: dict, name: str) -> dict:
    return next(h for h in doc["hosts"] if h["name"] == name)


def _full():
    return builder.build(_sources(), partial=True)


def test_lock_states_of_every_host_equal_the_expected_snapshot():
    doc, _ = _full()
    want = [(h["name"], h["lock"]) for h in EXPECTED["hosts"]]
    assert [(h["name"], h["lock"]) for h in doc["hosts"]] == want
    alpha = _host(doc, "mr-alpha-server")["lock"]
    assert alpha["state"] == "UNLOCKED" and alpha["extra"] == {"note": "example maintenance window"}


def test_a_host_missing_from_the_registry_is_locked_by_default():
    extra = _text("ssh_config").replace(
        "# ===== GROUP: spare =====",
        "Host mr-omega-server\n    HostName 192.0.2.60\n\n# ===== GROUP: spare =====",
    )
    doc, _ = builder.build(_sources(ssh_config=extra), partial=True)
    assert _host(doc, "mr-omega-server")["lock"] == {
        "state": "LOCKED",
        "unlocked_for": None,
        "unlocked_by_text": None,
        "unlocked_at": None,
        "extra": {},
        "extra_order": [],
        "lock_seq": None,
    }
    doc, _ = builder.build(_sources(lock_registry=None), partial=True)
    assert _host(doc, "mr-alpha-server")["lock"] is None  # no registry, no lock facts (diff only)


def test_lock_exceptions_and_lanes_equal_the_expected_snapshot():
    doc, _ = _full()
    assert doc["lock_exceptions"] == EXPECTED["lock_exceptions"]
    general = next(e for e in doc["lock_exceptions"] if e["id"] == "example-general")
    assert general["lanes"] == [] and general["field_order"] == ["purpose", "url"]


def test_lanes_use_the_built_hosts_aliases_and_ips():
    registry = _text("registry.yaml").replace(
        '    fallback_for_review: "mr-delta-server"\n', '    fallback_for_review: "someone else"\n'
    )
    doc, _ = builder.build(_sources(lock_registry=registry), partial=True)
    review = next(e for e in doc["lock_exceptions"] if e["id"] == "example-review")
    keys = ["fallback_for_review", "fallback_url", "fallback_model"]
    # delta-server.invalid in fallback_url (FQDN of an alias) still links delta
    assert {"lane": "fallback", "host": "mr-delta-server", "keys": keys} in review["lanes"]


def test_lock_audit_lines_equal_the_expected_snapshot_and_orphans_are_reported():
    doc, report = _full()
    assert doc["lock_audit"] == EXPECTED["lock_audit"]
    assert report.orphan_audit_hosts == ["mr-omega-device"]


def test_audit_host_resolves_through_aliases():
    log = _text("audit.log").replace('"host": "mr-beta-server"', '"host": "mr-beta"')
    _, report = builder.build(_sources(lock_audit=log), partial=True)
    assert report.orphan_audit_hosts == ["mr-omega-device"]


def test_settings_and_registry_texts_equal_the_expected_snapshot():
    doc, _ = _full()
    assert doc["settings"] == EXPECTED["settings"]
    want = [t for t in EXPECTED["artifact_texts"] if t["artifact"] == "lock_registry"]
    assert [t for t in doc["artifact_texts"] if t["artifact"] == "lock_registry"] == want


def test_a_full_build_needs_the_audit_log():
    with pytest.raises(builder.BuildError, match="lock_audit"):
        builder.build(_sources(lock_audit=None))
    doc, _ = builder.build(_sources(lock_audit=None), partial=True)
    assert doc["lock_audit"] == []
