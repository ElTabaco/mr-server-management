"""T58A: the canonical synthetic dataset (plan 1.15) and its derived expected snapshot."""

import hashlib
import importlib.util
import ipaddress
import json
import re
from pathlib import Path

import pytest

from msm_inventory import llm_record, snapshot

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
GREEK = ("alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "omega")


def _derive_module():
    spec = importlib.util.spec_from_file_location("synthetic_derive", FIX / "derive.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def test_derive_output_equals_the_committed_expected_snapshot_byte_for_byte():
    mod = _derive_module()
    assert mod.render(mod.derive(DATASET)) == (FIX / "expected_snapshot.json").read_text(encoding="utf-8")


def test_expected_snapshot_is_valid_and_normalized():
    expected = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
    assert snapshot.validate(expected) == []
    assert snapshot.normalize(expected) == expected
    assert expected["format"] == snapshot.FORMAT


def test_counts_match_plan_1_15():
    hosts = DATASET["hosts"]
    assert len(hosts) == 7
    assert [g["name"] for g in sorted(DATASET["groups"], key=lambda g: g["sort_order"])] == [
        "cluster",
        "compute",
        "media",
        "lab",
        "spare",
    ]
    assert sum(len(h["aliases"]) for h in hosts) == 6
    assert len({h["ip"] for h in hosts}) == 7
    assert [e["id"] for e in DATASET["exceptions"]] == [
        "example-review",
        "example-inference",
        "example-general",
    ]
    assert len(DATASET["audit"]) == 10  # 9 of plan 1.15 + the B16-D1 multi-line line
    assert [s["name"] for s in DATASET["services"]] == ["example-api", "mr-beta-server-llm-endpoint"]
    by_group = {}
    for h in hosts:
        by_group.setdefault(h["group"], []).append(h["name"])
    assert by_group == {
        "cluster": ["mr-alpha-server", "mr-gamma-nas"],
        "compute": ["mr-beta-server", "mr-delta-server"],
        "media": ["mr-epsilon-device", "mr-zeta-device"],
        "lab": ["mr-eta-device"],
    }


def _host(name):
    return next(h for h in DATASET["hosts"] if h["name"] == name)


def test_host_details_of_plan_1_15():
    alpha = _host("mr-alpha-server")
    assert alpha["lock"]["state"] == "UNLOCKED" and alpha["lock"]["unlocked_for"] == "example-task"
    assert alpha["lock"]["unlocked_by_text"] == "Freigabe für Wartung – ok ✓"
    assert alpha["lock"]["extra_order"] == ["note"]
    assert len(alpha["artifacts"]["ssh_sudo"]["names"]) == 3
    assert ["User", "nasuser"] in _host("mr-gamma-nas")["ssh_options"]
    delta = _host("mr-delta-server")
    assert delta["aliases"] == ["mr-delta", "delta-server"]
    assert ["PubkeyAuthentication", "no"] in delta["ssh_options"]
    assert ["PreferredAuthentications", "password"] in delta["ssh_options"]
    assert delta["access"][0]["password_login"] is True
    assert len(_host("mr-epsilon-device")["artifacts"]["ssh_sudo"]["names"]) == 2
    assert len(_host("mr-epsilon-device")["artifacts"]["ssh_config"]["comment_before"]) == 2
    zeta = _host("mr-zeta-device")
    assert zeta["entity_type"] == "adb-device" and set(zeta["artifacts"]) == {
        "lock_registry",
        "server_groups",
    }
    eta = _host("mr-eta-device")
    assert eta["is_container_host"] is True
    assert eta["artifacts"]["ssh_config"]["names"] == ["mr-eta-device", "mr-eta", "192.0.2.50"]
    assert ["HostName", "host.containers.internal"] in eta["ssh_options"]
    assert ["HostKeyAlias", "mr-eta-device"] in eta["ssh_options"]
    assert all(h["lock"]["state"] == "LOCKED" for h in DATASET["hosts"] if h["name"] != "mr-alpha-server")
    assert next(g for g in DATASET["groups"] if g["name"] == "media")["hard_restriction"]


def test_llm_records_of_plan_1_15():
    beta = _host("mr-beta-server")["llm"]
    delta = _host("mr-delta-server")["llm"]
    assert beta["record_name"] == "mr-beta-server" and delta["record_name"] == "delta-server"
    assert len(beta["record"]["history"]["changes"]) == 2 and beta["record"]["history"]["failures"] == []
    assert beta["record"]["verification"]["last_verified_at"] == {"$yaml": "date", "v": "2026-01-15"}
    assert delta["record"]["history"]["failures"] == "none"
    assert len(delta["record"]) < len(beta["record"])
    for rec in (beta, delta):
        assert llm_record.rebuild(llm_record.split(rec["record"])) == rec["record"]


def test_audit_lines_of_plan_1_15():
    lines = DATASET["audit"]
    assert [(a["action"], a.get("host", a.get("exception_id", "*"))) for a in lines] == [
        ("add", "mr-alpha-server"),
        ("exception-add", "example-review"),
        ("unlock", "mr-alpha-server"),
        ("relock", "mr-gamma-nas"),
        ("relock", "*"),
        ("add", "mr-zeta-device"),
        ("unlock", "mr-beta-server"),
        ("relock", "mr-beta-server"),
        ("unlock", "mr-omega-device"),
        ("unlock", "mr-omega-device"),  # B16-D1 (b): the real form - a line feed in the authorization text
    ]
    assert lines[4]["all"] is True
    assert "mr-omega-device" not in {h["name"] for h in DATASET["hosts"]}


def test_natural_keys_and_import_sources_in_the_expected_snapshot():
    expected = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
    seen = {}
    for row in expected["lock_audit"]:
        canon = json.dumps(row["line"], sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        seen[canon] = seen.get(canon, 0) + 1
        assert row["natural_key"] == hashlib.sha256(canon.encode()).hexdigest() + f":{seen[canon]}"
        assert row["source"] == "import" and row["key_order"] == list(row["line"])
    for host in expected["hosts"]:
        for nic in host["interfaces"]:
            assert nic["sources"]["ip"]["ref"] == "import:lock_registry"
        if host["llm"]:
            for fact in (host["hardware"], host["os"]):
                if fact is not None:
                    assert fact["sources"] and all(
                        s["ref"] == "import:llm_registry" for s in fact["sources"].values()
                    )
            assert all(e["source"] == "import:llm_registry" for e in host["events"])
    beta = next(h for h in expected["hosts"] if h["name"] == "mr-beta-server")
    assert beta["hardware"]["cpu"] == "example-cpu-2" and beta["os"]["kernel"] == "6.12.0-example"
    assert beta["llm"]["model"] == "example-model-a" and beta["llm"]["checklist"]["model_installed"] is True
    assert [e["action"] for e in beta["events"]] == ["deploy", "tune"]


def test_entity_type_is_not_an_import_fact():
    """No source format carries an entity type: the import snapshot holds the builder default `server`.
    dataset.json keeps the real type, which Phase-2 population (A2) sets later (like MACs, survey facts)."""
    expected = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
    assert {h["entity_type"] for h in expected["hosts"]} == {"server"}
    assert {h["entity_type"] for h in DATASET["hosts"]} == {"server", "nas", "device", "adb-device"}


def test_only_import_facts_are_in_the_import_snapshot():
    """FFIX for the T24B golden: the entity-type catalogue (migration seed, owner) and the notes-sourced
    service (population, A2) are no import facts; the LLM endpoint service is named
    `<record_name>-llm-endpoint` and has no status (servers.yaml carries URL, port and protocol only)."""
    expected = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
    assert expected["entity_types"] == []
    assert [s["name"] for s in expected["services"]] == ["mr-beta-server-llm-endpoint"]
    svc = expected["services"][0]
    assert svc["status"] is None and {s["ref"] for s in svc["sources"].values()} == {"import:llm_registry"}
    beta = next(h for h in DATASET["hosts"] if h["name"] == "mr-beta-server")
    assert svc["name"] == beta["llm"]["record_name"] + "-llm-endpoint"


def test_lanes_follow_the_lane_rule():
    def lanes(fields: dict, hosts: dict) -> set:
        found = set()
        prefixes = {}
        for k in fields:
            prefixes.setdefault(k.split("_", 1)[0], []).append(k)
        for key, value in fields.items():
            host = None
            for name, tokens in hosts.items():
                if isinstance(value, str) and (
                    value in tokens
                    or re.match(r"^https?://([^/:]+)", value or "")
                    and re.match(r"^https?://([^/:]+)", value).group(1) in tokens
                ):
                    host = name
            if host is None:
                continue
            p = key.split("_", 1)[0]
            ks = prefixes[p]
            lane = (
                p
                if len(ks) >= 2 and any(k.endswith(("_for_review", "_url", "_model")) for k in ks)
                else "main"
            )
            found.add((lane, host))
        return found

    tokens = {h["name"]: {h["name"], *h["aliases"], h["ip"]} for h in DATASET["hosts"]}
    for exc in DATASET["exceptions"]:
        assert lanes(exc["fields"], tokens) == {(lane["lane"], lane["host"]) for lane in exc["lanes"]}, exc[
            "id"
        ]


def _strings(x):
    if isinstance(x, str):
        yield x
    elif isinstance(x, list):
        for i in x:
            yield from _strings(i)
    elif isinstance(x, dict):
        for k, v in x.items():
            yield k
            yield from _strings(v)


@pytest.mark.parametrize("name", ["dataset.json", "expected_snapshot.json"])
def test_only_synthetic_values(name):
    text = (FIX / name).read_text(encoding="utf-8")
    for ip in re.findall(r"\b\d{1,3}(?:\.\d{1,3}){3}(?:/\d+)?\b", text):
        net = ipaddress.ip_network(ip, strict=False)
        assert any(net.subnet_of(ipaddress.ip_network(n)) for n in ("192.0.2.0/24", "198.51.100.0/24")), ip
    for mac in re.findall(r"\b[0-9a-f]{2}(?::[0-9a-f]{2}){5}\b", text):
        assert mac.startswith("00:00:5e:00:53:"), mac
    for host in re.findall(r"https?://([^/:\"]+)", text):
        assert host.endswith(".invalid") or ipaddress.ip_address(host), host
    names = [h["name"] for h in DATASET["hosts"]]
    assert all(re.fullmatch(rf"mr-({'|'.join(GREEK)})-[a-z]+", n) for n in names)
