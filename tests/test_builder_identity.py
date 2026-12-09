"""B6 rework (B6:b1, b2, b3): identity resolution of the snapshot builder never merges two entries of one
source silently, emits every group once, and reports ssh-sudo entries that match no host."""

import json
from pathlib import Path

import pytest

from msm_inventory import builder, snapshot
from msm_inventory.parsers import llm_registry, lock_audit, lock_registry, server_groups, ssh_config, ssh_sudo

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))


def _text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def _sources(**replace) -> builder.Sources:
    texts = {
        "lock_registry": _text("registry.yaml"),
        "ssh_config": _text("ssh_config"),
        "ssh_sudo": _text("ssh-sudo"),
        "server_groups": _text("Server-Groups.md"),
        "llm_registry": _text("servers.yaml"),
    } | replace
    return builder.Sources(
        lock_registry=lock_registry.parse(texts["lock_registry"]) if texts["lock_registry"] else None,
        ssh_config=ssh_config.parse(texts["ssh_config"]) if texts["ssh_config"] else None,
        ssh_sudo=ssh_sudo.parse(texts["ssh_sudo"]) if texts["ssh_sudo"] else None,
        server_groups=server_groups.parse(texts["server_groups"]) if texts["server_groups"] else None,
        lock_audit=lock_audit.parse(_text("audit.log")),
        llm_registry=llm_registry.parse(texts["llm_registry"]) if texts["llm_registry"] else None,
        import_at=DATASET["import_at"],
    )


def _build(**replace):
    return builder.build(_sources(**replace), partial=True)


def _host(doc: dict, name: str) -> dict:
    return next(h for h in doc["hosts"] if h["name"] == name)


def _names(doc: dict) -> list[str]:
    return [h["name"] for h in doc["hosts"]]


REGISTRY_ONLY = {"ssh_config": "", "ssh_sudo": "", "server_groups": "", "llm_registry": ""}


def _registry_blocks(text: str) -> tuple[str, list[str], str]:
    """(head, host blocks, tail) of the fixture registry; a block starts with '  - name:'."""
    head, rest = text.split("hosts:\n", 1)
    body, tail = rest.split("\nexceptions:", 1)
    parts = body.split("  - name: ")
    blocks = ["  - name: " + p for p in parts[1:]]
    return head + "hosts:\n" + parts[0], blocks, "\nexceptions:" + tail


def _registry(blocks: list[str], text: str | None = None) -> str:
    head, _, tail = _registry_blocks(text or _text("registry.yaml"))
    return head + "".join(blocks) + tail


def _block(name: str) -> str:
    _, blocks, _ = _registry_blocks(_text("registry.yaml"))
    return next(b for b in blocks if b.startswith(f'  - name: "{name}"'))


def _lock_states(reg_text: str) -> dict:
    return {h["name"]: h["state"] for h in lock_registry.parse(reg_text).hosts}


# ---------------------------------------------------------------- B6:b1 identity


@pytest.mark.parametrize("unlocked_first", [True, False], ids=["unlocked-first", "locked-first"])
@pytest.mark.parametrize("only_registry", [False, True], ids=["all-sources", "registry-only"])
def test_two_registry_hosts_sharing_an_ip_stay_two_hosts_with_their_own_lock_state(
    unlocked_first, only_registry
):
    alpha = _block("mr-alpha-server")  # UNLOCKED, 192.0.2.10
    gamma = _block("mr-gamma-nas").replace('ip: "192.0.2.30"', 'ip: "192.0.2.10"')  # LOCKED
    _, blocks, _ = _registry_blocks(_text("registry.yaml"))
    rest = [
        b for b in blocks if not b.startswith(('  - name: "mr-alpha-server"', '  - name: "mr-gamma-nas"'))
    ]
    reg = _registry(([alpha, gamma] if unlocked_first else [gamma, alpha]) + rest)
    doc, report = _build(lock_registry=reg, **(REGISTRY_ONLY if only_registry else {}))
    names = _names(doc)
    assert len(names) == len(set(names))
    assert {"mr-alpha-server", "mr-gamma-nas"} <= set(names)
    for name, state in _lock_states(reg).items():
        assert _host(doc, name)["lock"]["state"] == state, name
    assert _host(doc, "mr-gamma-nas")["lock"]["state"] == "LOCKED"
    assert _host(doc, "mr-alpha-server")["aliases"] == ["mr-alpha"]
    second = "mr-gamma-nas" if unlocked_first else "mr-alpha-server"
    first = "mr-alpha-server" if unlocked_first else "mr-gamma-nas"
    assert {
        "artifact": "lock_registry",
        "entry": second,
        "shares": "192.0.2.10",
        "with": first,
    } in report.ambiguous


def test_a_registry_host_sharing_an_alias_is_kept_and_reported():
    beta = _block("mr-beta-server")
    delta = _block("mr-delta-server").replace('aliases: ["mr-delta", "delta-server"]', 'aliases: ["mr-beta"]')
    _, blocks, _ = _registry_blocks(_text("registry.yaml"))
    rest = [
        b for b in blocks if not b.startswith(('  - name: "mr-beta-server"', '  - name: "mr-delta-server"'))
    ]
    doc, report = _build(lock_registry=_registry([beta, delta, *rest]), **REGISTRY_ONLY)
    assert {"mr-beta-server", "mr-delta-server"} <= set(_names(doc))
    assert _host(doc, "mr-beta-server")["interfaces"][0]["ip"] == "192.0.2.20"
    assert _host(doc, "mr-delta-server")["interfaces"][0]["ip"] == "192.0.2.21"
    assert {
        "artifact": "lock_registry",
        "entry": "mr-delta-server",
        "shares": "mr-beta",
        "with": "mr-beta-server",
    } in report.ambiguous


# the SSH parser already refuses a pattern in two Host entries; a registry-only alias is the remaining path
def _reg_beta2() -> str:
    return _text("registry.yaml").replace('aliases: ["mr-beta"]', 'aliases: ["mr-beta", "mr-beta2"]')


def test_a_second_ssh_block_for_one_host_is_refused_not_merged():
    extra = _text("ssh_config").replace(
        "# ===== GROUP: media =====",
        "Host mr-beta2\n    HostName 192.0.2.99\n    User svcuser\n\n# ===== GROUP: media =====",
    )
    with pytest.raises(builder.BuildError, match="two ssh_config entries name one host"):
        _build(ssh_config=extra, lock_registry=_reg_beta2())


def test_two_vault_rows_sharing_an_ip_stay_two_hosts_and_are_reported():
    row = next(
        line for line in _text("Server-Groups.md").split("\n") if line.startswith("| mr-zeta-device |")
    )
    row += "\n"
    sg = _text("Server-Groups.md").replace(
        row, row + "| mr-omega-device | 192.0.2.41 | - | adb | spare stick |\n"
    )
    assert sg != _text("Server-Groups.md")
    doc, report = _build(server_groups=sg, lock_registry="", ssh_config="", ssh_sudo="", llm_registry="")
    assert {"mr-zeta-device", "mr-omega-device"} <= set(_names(doc))
    assert _host(doc, "mr-zeta-device")["vault_row"]["cells"]["Role/Status"] == "media stick"
    assert _host(doc, "mr-omega-device")["vault_row"]["cells"]["Role/Status"] == "spare stick"
    assert {
        "artifact": "server_groups",
        "entry": "mr-omega-device",
        "shares": "192.0.2.41",
        "with": "mr-zeta-device",
    } in report.ambiguous


def test_an_entry_whose_names_point_to_two_hosts_is_refused():
    both = _text("ssh_config").replace("Host mr-gamma-nas\n", "Host mr-gamma-nas mr-beta2\n")
    with pytest.raises(builder.BuildError, match="names two hosts"):
        _build(ssh_config=both, lock_registry=_reg_beta2())


def test_a_name_conflict_reports_the_name_the_snapshot_carries():
    swapped = _text("ssh_config").replace("Host mr-beta-server mr-beta\n", "Host mr-beta mr-beta-server\n")
    doc, report = _build(ssh_config=swapped)
    conflict = next(c for c in report.conflicts if c.field == "hosts.mr-beta-server.name")
    assert conflict.chosen == "mr-beta-server" == _host(doc, "mr-beta-server")["name"]


def test_the_unchanged_fixture_has_no_ambiguities_and_no_orphans():
    _, report = builder.build(_sources())
    assert report.ambiguous == [] and report.orphan_sudo_entries == []


# ---------------------------------------------------------------- B6:b2 groups once


def test_a_registry_only_group_with_two_hosts_is_emitted_once():
    reg = _text("registry.yaml").replace('group: "media"', 'group: "zz-new"')
    doc, _ = _build(lock_registry=reg)
    names = [g["name"] for g in doc["groups"]]
    assert names.count("zz-new") == 1 and len(names) == len(set(names))
    assert snapshot.validate(doc) == []


@pytest.mark.parametrize("keep", ["lock_registry", "ssh_config", "server_groups"])
def test_every_single_source_partial_build_is_a_valid_snapshot(keep):
    blank = {k: "" for k in ("lock_registry", "ssh_config", "ssh_sudo", "server_groups", "llm_registry")}
    blank.pop(keep)
    doc, _ = _build(**blank)
    names = [g["name"] for g in doc["groups"]]
    assert len(names) == len(set(names))
    assert snapshot.validate(doc) == []


# ---------------------------------------------------------------- B6:b3 ssh-sudo orphans


def _sudo_with(line: str) -> str:
    anchor = "    # lab\n"
    return _text("ssh-sudo").replace(anchor, line + anchor)


def test_an_ssh_sudo_entry_matching_no_host_is_reported():
    sudo = _sudo_with('    "MR_OMEGA_SUDO_PASSWORD": ("mr-omega-server", "mr-omega"),\n')
    doc, report = _build(ssh_sudo=sudo)
    assert report.orphan_sudo_entries == ["mr-omega-server"]
    assert all(
        h["artifacts"].get("ssh_sudo", {}).get("names", [None])[0] != "mr-omega-server" for h in doc["hosts"]
    )


def test_a_second_ssh_sudo_entry_for_one_host_is_reported():
    sudo = _sudo_with('    "MR_BETA_OTHER_PASSWORD": ("mr-beta", "192.0.2.20"),\n')
    doc, report = _build(ssh_sudo=sudo)
    beta = _host(doc, "mr-beta-server")
    assert beta["artifacts"]["ssh_sudo"]["names"] == ["mr-beta-server", "mr-beta"]
    assert beta["access"][0]["sudo_secret_ref"] == "MR_BETA_SUDO_PASSWORD"
    assert {
        "artifact": "ssh_sudo",
        "entry": "mr-beta",
        "shares": "mr-beta",
        "with": "mr-beta-server",
    } in report.ambiguous


def test_a_host_with_a_sudo_entry_but_no_ssh_block_keeps_the_secret_name():
    doc, report = _build(ssh_config="")
    alpha = _host(doc, "mr-alpha-server")
    assert alpha["artifacts"]["ssh_sudo"]["names"][0] == "mr-alpha-server"
    ssh = [a for a in alpha["access"] if a["protocol"] == "ssh"]
    assert ssh and ssh[0]["sudo_secret_ref"] == "MR_ALPHA_SUDO_PASSWORD"
    assert report.orphan_sudo_entries == []


def test_an_adb_vault_cell_keeps_its_adb_row_next_to_an_ssh_sudo_row():
    """B7:b3r - the adb row follows the vault Access cell alone, not 'no access row yet'."""
    sudo = _sudo_with('    "MR_ZETA_SUDO_PASSWORD": ("mr-zeta-device", "192.0.2.41"),\n')
    doc, report = _build(ssh_sudo=sudo)
    zeta = _host(doc, "mr-zeta-device")
    assert sorted(a["protocol"] for a in zeta["access"]) == ["adb", "ssh"]
    assert report.orphan_sudo_entries == []
