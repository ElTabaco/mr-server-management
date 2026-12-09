"""T23: snapshot builder part A - hosts, aliases, groups, interfaces, access, SSH options, artifact entries
and vault rows from the parsed source files, with the plan 1.3 precedence and report.conflicts."""

import json
from pathlib import Path

import pytest

from msm_inventory import builder, snapshot
from msm_inventory.parsers import llm_registry, lock_audit, lock_registry, server_groups, ssh_config, ssh_sudo

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))


def _text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def _sources(**replace) -> builder.Sources:
    texts = {
        "lock_registry": _text("registry.yaml"),
        "ssh_config": _text("ssh_config"),
        "ssh_sudo": _text("ssh-sudo"),
        "server_groups": _text("Server-Groups.md"),
    } | replace
    return builder.Sources(
        lock_registry=lock_registry.parse(texts["lock_registry"]) if texts["lock_registry"] else None,
        ssh_config=ssh_config.parse(texts["ssh_config"]) if texts["ssh_config"] else None,
        ssh_sudo=ssh_sudo.parse(texts["ssh_sudo"]) if texts["ssh_sudo"] else None,
        server_groups=server_groups.parse(texts["server_groups"]) if texts["server_groups"] else None,
        lock_audit=lock_audit.parse(_text("audit.log")),
        llm_registry=llm_registry.parse(_text("servers.yaml")),
        import_at=DATASET["import_at"],
    )


def _build(**replace):
    return builder.build(_sources(**replace), partial=True)


def _host(doc: dict, name: str) -> dict:
    return next(h for h in doc["hosts"] if h["name"] == name)


# ---------------------------------------------------------------- precedence, one source at a time


def test_ip_comes_from_the_registry_first_and_a_differing_source_is_a_conflict():
    doc, report = _build(ssh_config=_text("ssh_config").replace("HostName 192.0.2.10", "HostName 192.0.2.99"))
    nic = _host(doc, "mr-alpha-server")["interfaces"][0]
    assert nic["ip"] == "192.0.2.10"
    assert nic["sources"]["ip"]["ref"] == "import:lock_registry"
    conflict = next(c for c in report.conflicts if c.field == "hosts.mr-alpha-server.ip")
    assert conflict.sources == {
        "lock_registry": "192.0.2.10",
        "ssh_config": "192.0.2.99",
        "server_groups": "192.0.2.10",
    }
    assert conflict.chosen == "192.0.2.10"


def test_ip_falls_back_to_ssh_hostname_then_vault_cell():
    doc, report = _build(lock_registry="")
    assert _host(doc, "mr-alpha-server")["interfaces"][0]["sources"]["ip"]["ref"] == "import:ssh_config"
    # container host: HostName is not an IP, so the vault IP cell is next
    eta = _host(doc, "mr-eta-device")["interfaces"][0]
    assert (eta["ip"], eta["sources"]["ip"]["ref"]) == ("192.0.2.50", "import:server_groups")
    assert report.conflicts == []


def test_group_comes_from_the_registry_first_then_ssh_then_vault():
    sg = _text("Server-Groups.md").replace(
        "| mr-gamma-nas | 192.0.2.30 | nasuser | ssh key | storage, not a K8s node |\n", ""
    )
    gamma_row = "| mr-gamma-nas | 192.0.2.30 | nasuser | ssh key | storage, not a K8s node |\n"
    sg = sg.replace("| mr-beta-server | 192.0.2.20 |", gamma_row + "| mr-beta-server | 192.0.2.20 |")
    doc, report = _build(server_groups=sg)
    assert _host(doc, "mr-gamma-nas")["group"] == "cluster"
    conflict = next(c for c in report.conflicts if c.field == "hosts.mr-gamma-nas.group")
    assert conflict.sources == {
        "lock_registry": "cluster",
        "ssh_config": "cluster",
        "server_groups": "compute",
    }
    doc, _ = _build(lock_registry="", server_groups=sg)
    assert _host(doc, "mr-gamma-nas")["group"] == "cluster"  # SSH group block before the vault section


def test_name_sources_follow_the_precedence_and_add_hosts_found_only_later():
    # a host only in the SSH config becomes a host; one only in the vault table too
    extra_ssh = _text("ssh_config").replace(
        "# ===== GROUP: spare =====",
        "Host mr-omega-server\n    HostName 192.0.2.60\n\n# ===== GROUP: spare =====",
    )
    doc, _ = _build(ssh_config=extra_ssh)
    theta = _host(doc, "mr-omega-server")
    assert theta["group"] == "lab"
    assert theta["interfaces"][0]["sources"]["ip"]["ref"] == "import:ssh_config"
    names = [h["name"] for h in doc["hosts"]]
    assert len(names) == len(set(names)) == 8


def test_an_ssh_host_matched_by_alias_reports_a_name_conflict():
    swapped = _text("ssh_config").replace("Host mr-beta-server mr-beta\n", "Host mr-beta mr-beta-server\n")
    doc, report = _build(ssh_config=swapped)
    assert "mr-beta" not in [h["name"] for h in doc["hosts"]]
    conflict = next(c for c in report.conflicts if c.field == "hosts.mr-beta-server.name")
    assert conflict.sources == {
        "lock_registry": "mr-beta-server",
        "ssh_config": "mr-beta",
        "server_groups": "mr-beta-server",
    }
    assert conflict.chosen == "mr-beta-server"


def test_full_builds_need_every_source_partial_builds_are_for_diff_only():
    with pytest.raises(builder.BuildError, match="missing source"):
        builder.build(_sources(ssh_sudo=""))
    doc, _ = builder.build(_sources(ssh_sudo=""), partial=True)
    assert _host(doc, "mr-alpha-server")["access"][0]["sudo_secret_ref"] is None


# ---------------------------------------------------------------- derived parts


def test_access_ssh_options_and_container_flag():
    doc, _ = _build()
    delta = _host(doc, "mr-delta-server")
    assert delta["access"] == [
        {
            "protocol": "ssh",
            "port": 22,
            "credential_ref": None,
            "sudo_secret_ref": "MR_DELTA_SSH_PASSWORD",
            "password_login": True,
        }
    ]
    assert delta["ssh_options"][2:] == [
        ["PubkeyAuthentication", "no"],
        ["PreferredAuthentications", "password"],
    ]
    zeta = _host(doc, "mr-zeta-device")
    assert zeta["access"][0]["protocol"] == "adb" and zeta["ssh_options"] == []
    eta = _host(doc, "mr-eta-device")
    assert eta["is_container_host"] is True
    assert eta["sources"]["is_container_host"]["ref"] == "import:ssh_config"


def test_artifact_entries_and_vault_rows_keep_file_order():
    doc, _ = _build()
    alpha = _host(doc, "mr-alpha-server")
    assert alpha["artifacts"] == _host(EXPECTED, "mr-alpha-server")["artifacts"]
    assert _host(doc, "mr-gamma-nas")["artifacts"]["ssh_config"]["sort_order"] == 20
    assert _host(doc, "mr-eta-device")["artifacts"]["lock_registry"]["sort_order"] == 70
    assert alpha["vault_row"] == {
        "cells": {"Access": "ssh key, sudo", "Role/Status": "control node, active"},
        "sort_order": 10,
    }


def test_groups_from_ssh_group_blocks_and_vault_sections():
    doc, _ = _build()
    got = {g["name"]: g for g in doc["groups"]}
    for g in EXPECTED["groups"]:
        for key in (
            "sort_order",
            "description",
            "hard_restriction",
            "ssh_comment",
            "vault",
            "ssh_blank_after_comment",
        ):
            assert got[g["name"]][key] == g[key], (g["name"], key)


def test_build_output_is_a_valid_normalized_snapshot_and_deterministic():
    doc, _ = _build()
    assert snapshot.validate(doc) == []
    assert snapshot.normalize(doc) == doc
    assert json.dumps(_build()[0], sort_keys=True) == json.dumps(doc, sort_keys=True)


# ---------------------------------------------------------------- golden: hosts part == expected snapshot

HOST_KEYS_FROM_SOURCES = (
    "name",
    "group",
    "aliases",
    "interfaces",
    "access",
    "ssh_options",
    "artifacts",
    "vault_row",
    "is_container_host",
    "device_hostname",
    "purpose_restriction",
    "status",
    "notes_link",
)


def test_hosts_part_of_the_fixture_build_equals_the_expected_snapshot_for_source_owned_fields():
    doc, report = builder.build(_sources())
    assert report.conflicts == []
    assert [h["name"] for h in doc["hosts"]] == [h["name"] for h in EXPECTED["hosts"]]
    for got, want in zip(doc["hosts"], EXPECTED["hosts"], strict=True):
        for key in HOST_KEYS_FROM_SOURCES:
            assert got[key] == want[key], (want["name"], key)


# lock is builder part B1 (T24A); llm/hardware/os/events are part B2 (T24B)
NOT_PART_A = ("lock", "llm", "hardware", "os", "events")


def test_hosts_part_of_the_fixture_build_equals_the_expected_snapshot_exactly():
    doc, _ = builder.build(_sources())
    got = [{k: v for k, v in h.items() if k not in NOT_PART_A} for h in doc["hosts"]]
    want = [{k: v for k, v in h.items() if k not in NOT_PART_A} for h in EXPECTED["hosts"]]
    assert got == want


def test_groups_of_the_fixture_build_equal_the_expected_snapshot_exactly():
    doc, _ = builder.build(_sources())
    assert doc["groups"] == EXPECTED["groups"]


def test_role_is_the_role_status_cell_and_sourced_from_the_vault():
    doc, _ = _build(
        server_groups=_text("Server-Groups.md").replace("| storage, not a K8s node |", "| archive box |")
    )
    gamma = _host(doc, "mr-gamma-nas")
    assert gamma["role"] == "archive box"
    assert gamma["sources"]["role"]["ref"] == "import:server_groups"
    doc, _ = _build(server_groups=_text("Server-Groups.md").replace("| Role/Status |", "| Notes |"))
    gamma = _host(doc, "mr-gamma-nas")
    assert gamma["role"] is None and "role" not in gamma["sources"]


def test_every_host_heading_is_a_vault_doc_link():
    doc, _ = _build()
    assert _host(doc, "mr-delta-server")["doc_links"] == [
        {"kind": "vault", "target": "Projects/Server-Groups#mr-delta-server", "title": "mr-delta-server"}
    ]
    doc, _ = _build(server_groups=_text("Server-Groups.md").replace("### mr-delta-server\n", ""))
    assert _host(doc, "mr-delta-server")["doc_links"] == []


def test_usage_rule_is_the_first_comment_line_after_the_description_that_is_not_hard():
    swapped = _text("ssh_config").replace(
        "# media playback\n# HARD: media only\n", "# HARD: media only\n# media playback\n"
    )
    doc, _ = _build(ssh_config=swapped)
    media = next(g for g in doc["groups"] if g["name"] == "media")
    assert (media["usage_rule"], media["hard_restriction"]) == ("media playback", "media only")
    spare = next(g for g in _build()[0]["groups"] if g["name"] == "spare")
    assert spare["usage_rule"] == "no hosts yet"  # a placeholder in the rule position is taken as written
