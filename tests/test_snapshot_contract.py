"""T10: snapshot contract msm-snapshot/2 (plan 1.4) - normalize + validate. Small inline documents only."""

import copy
import json
from pathlib import Path

import pytest

from msm_inventory import snapshot

REPO = Path(__file__).resolve().parent.parent
CORPUS = json.loads((REPO / "tests" / "data" / "malicious_corpus.json").read_text(encoding="utf-8"))


def minimal() -> dict:
    return {
        "format": "msm-snapshot/2",
        "settings": {"lock.version": 1, "lock.default_state": "LOCKED"},
        "artifact_texts": [
            {"artifact": "ssh_config", "slot": "header", "body": "# example header\n# second line"},
            {
                "artifact": "ssh_config",
                "slot": "defaults",
                "body": "Host *\n    User svcuser\n    ConnectTimeout 10",
            },
        ],
        "entity_types": [
            {"name": "server", "applies_to": "host", "description": "a server", "required_facts": []}
        ],
        "groups": [
            {"name": "group-b", "sort_order": 20, "ssh_comment": ["# b"]},
            {"name": "group-a", "sort_order": 10, "ssh_comment": ["# a"], "vault": {"heading": "## A"}},
        ],
        "hosts": [
            {
                "name": "mr-alpha",
                "entity_type": "server",
                "group": "group-a",
                "role": "example role",
                "aliases": ["alpha"],
                "interfaces": [{"ifname": "eth0", "ip": "192.0.2.10", "mac": "00:00:5e:00:53:01", "ord": 0}],
                "access": [
                    {
                        "protocol": "ssh",
                        "port": 22,
                        "sudo_secret_ref": "MR_ALPHA_SUDO_PASSWORD",
                        "password_login": False,
                    }
                ],
                "ssh_options": [["HostName", "192.0.2.10"], ["User", "svcuser"]],
                "artifacts": {
                    "ssh_config": {
                        "sort_order": 10,
                        "names": ["mr-alpha", "alpha"],
                        "comment_before": ["# alpha"],
                    }
                },
                "lock": {"state": "LOCKED", "extra": {"note": "x"}, "extra_order": ["note"], "lock_seq": 1},
                "llm": {
                    "record_name": "mr-alpha",
                    "checklist": {"ok": True},
                    "layout": [["last_verified", {"$yaml": "date", "v": "2026-01-15"}]],
                    "revision": 1,
                },
                "vault_row": {"cells": {"Access": "ssh key"}, "sort_order": 10},
                "attributes": {"cpu_model": "example-cpu-1"},
                "sources": {
                    "role": {"kind": "import", "ref": "import:lock_registry", "at": "2026-01-01T00:00:00Z"}
                },
            }
        ],
        "services": [{"name": "example-api", "kind": "k8s", "host": None, "port": 8080}],
        "lock_exceptions": [
            {
                "id": "example-review",
                "fields": {"purpose": "review", "preferred_for_review": "mr-alpha"},
                "field_order": ["purpose", "preferred_for_review"],
                "lanes": [{"lane": "preferred", "host": "mr-alpha", "keys": ["preferred_for_review"]}],
                "sort_order": 10,
            }
        ],
        "lock_audit": [
            {
                "seq": 1,
                "line": {"action": "add", "host": "mr-alpha"},
                "key_order": ["action", "host"],
                "source": "import",
                "natural_key": "0" * 64 + ":1",
            }
        ],
    }


def test_minimal_inline_document_is_valid():
    assert snapshot.validate(snapshot.normalize(minimal())) == []


def test_format_constant():
    assert snapshot.FORMAT == "msm-snapshot/2"
    doc = minimal()
    doc["format"] = "msm-snapshot/1"
    assert [i.path for i in snapshot.validate(doc)] == ["$.format"]


def test_normalize_is_idempotent_and_does_not_mutate_its_input():
    doc = minimal()
    before = copy.deepcopy(doc)
    once = snapshot.normalize(doc)
    assert doc == before
    assert snapshot.normalize(once) == once
    assert json.dumps(once, sort_keys=True) == json.dumps(
        snapshot.normalize(copy.deepcopy(once)), sort_keys=True
    )


def test_normalize_sorts_by_sort_order_and_fills_optional_keys():
    n = snapshot.normalize(minimal())
    assert [g["name"] for g in n["groups"]] == ["group-a", "group-b"]
    g_b = n["groups"][1]
    assert g_b["description"] is None and g_b["vault"] is None and g_b["attributes"] == {}
    host = n["hosts"][0]
    assert host["hardware"] is None and host["os"] is None and host["storage"] == []
    assert host["doc_links"] == [] and host["events"] == []
    assert host["lock"]["unlocked_for"] is None and host["lock"]["unlocked_at"] is None
    assert (
        n["hosts"][0]["interfaces"][0]["sources"] == {} and n["hosts"][0]["interfaces"][0]["attributes"] == {}
    )
    assert n["groups"][0]["vault"] == {"heading": "## A", "intro": [], "columns": []}


def test_normalize_sorts_hosts_services_exceptions_and_audit():
    doc = minimal()
    doc["hosts"].append(copy.deepcopy(doc["hosts"][0]) | {"name": "mr-aaa", "aliases": []})
    doc["lock_audit"].insert(0, dict(doc["lock_audit"][0], seq=0, natural_key="1" * 64 + ":1"))
    n = snapshot.normalize(doc)
    assert [h["name"] for h in n["hosts"]] == ["mr-aaa", "mr-alpha"]
    assert [a["seq"] for a in n["lock_audit"]] == [0, 1]


# ---------------------------------------------------------------- malicious corpus at every field kind


def _inject(kind: str, value):
    doc = snapshot.normalize(minimal())
    host = doc["hosts"][0]
    if kind == "host_name":
        host["name"] = value
        return doc, "$.hosts[0].name"
    if kind == "alias":
        host["aliases"] = [value]
        return doc, "$.hosts[0].aliases[0]"
    if kind == "group_name":
        doc["groups"][0]["name"] = value
        return doc, "$.groups[0].name"
    if kind == "exception_id":
        doc["lock_exceptions"][0]["id"] = value
        return doc, "$.lock_exceptions[0].id"
    if kind == "record_name":
        host["llm"]["record_name"] = value
        return doc, "$.hosts[0].llm.record_name"
    if kind == "ssh_pattern":
        host["artifacts"]["ssh_config"]["names"] = [value]
        return doc, "$.hosts[0].artifacts.ssh_config.names[0]"
    if kind == "ssh_keyword":
        host["ssh_options"] = [[value, "yes"]]
        return doc, "$.hosts[0].ssh_options[0][0]"
    if kind.startswith("ssh_option."):
        host["ssh_options"] = [[kind.split(".", 1)[1], value]]
        return doc, "$.hosts[0].ssh_options[0][1]"
    if kind == "secret_name":
        host["access"][0]["sudo_secret_ref"] = value
        return doc, "$.hosts[0].access[0].sudo_secret_ref"
    if kind == "attribute_key":
        host["attributes"] = {value: "x"}
        return doc, "$.hosts[0].attributes"
    if kind == "text":
        host["role"] = value
        return doc, "$.hosts[0].role"
    if kind == "comment":
        host["artifacts"]["ssh_config"]["comment_before"] = [value]
        return doc, "$.hosts[0].artifacts.ssh_config.comment_before[0]"
    if kind == "markdown_cell":
        host["vault_row"]["cells"] = {"Access": value}
        return doc, "$.hosts[0].vault_row.cells.Access"
    if kind == "registry_value":
        host["lock"]["extra"] = {"note": value}
        return doc, "$.hosts[0].lock.extra.note"
    raise AssertionError(kind)


@pytest.mark.parametrize(
    "entry",
    CORPUS["entries"],
    ids=lambda e: f"{e['kind']}:{e['payload']}:{e['expect']}:{len(str(e['value']))}",
)
def test_each_malicious_value_is_reported_at_its_json_path(entry):
    doc, path = _inject(entry["kind"], entry["value"])
    issues = snapshot.validate(doc)
    at_path = [i for i in issues if i.path == path and i.kind != "secret"]
    if entry["expect"] == "reject":
        assert at_path, issues
    else:
        assert at_path == [], issues
    for issue in issues:  # never echo a value
        if isinstance(entry["value"], str) and len(entry["value"]) > 3 and entry["kind"] != "attribute_key":
            assert entry["value"] not in issue.reason


def test_secret_values_and_keys_are_reported_by_path_without_the_value():
    doc = snapshot.normalize(minimal())
    secretish = "".join(chr(65 + (i * 7) % 26) + str(i % 10) for i in range(24))
    doc["hosts"][0]["role"] = secretish
    doc["groups"][0]["attributes"] = {"api_token": "x"}
    issues = snapshot.validate(doc)
    assert ("$.hosts[0].role", "secret") in {(i.path, i.kind) for i in issues}
    assert ("$.groups[0].attributes.api_token", "secret") in {(i.path, i.kind) for i in issues}
    assert all(secretish not in i.reason and secretish not in i.path for i in issues)


@pytest.mark.parametrize(
    "leaf",
    [
        float("nan"),
        float("inf"),
        b"bytes",
        {1, 2},
        (1, 2),
        {"$yaml": "date"},
        {"$yaml": "python/object", "v": "x"},
        {"$yaml": "date", "v": 5},
        {"$yaml": "date", "v": "2026-01-15", "extra": 1},
    ],
    ids=repr,
)
def test_llm_leaves_must_be_json_or_a_valid_tag(leaf):
    doc = snapshot.normalize(minimal())
    doc["hosts"][0]["llm"]["layout"] = [["k", leaf]]
    paths = [i.path for i in snapshot.validate(doc)]
    assert any(p.startswith("$.hosts[0].llm.layout[0]") for p in paths), paths


def test_valid_tags_pass():
    doc = snapshot.normalize(minimal())
    doc["hosts"][0]["llm"]["layout"] = [
        ["a", {"$yaml": "date", "v": "2026-01-15"}],
        ["b", {"$yaml": "timestamp", "v": "2026-01-15T10:00:00+00:00"}],
        ["c", {"$yaml": "float", "v": "nan"}],
        ["d", {"$ref": "llm_server.model"}],
    ]
    assert snapshot.validate(doc) == []


@pytest.mark.parametrize(
    ("mutate", "path"),
    [
        (lambda d: d["hosts"][0].update(group="no-such-group"), "$.hosts[0].group"),
        (
            lambda d: d["lock_exceptions"][0]["lanes"][0].update(host="nobody"),
            "$.lock_exceptions[0].lanes[0].host",
        ),
        (lambda d: d["hosts"][0]["lock"].update(state="OPEN"), "$.hosts[0].lock.state"),
        (lambda d: d["hosts"][0]["access"][0].update(protocol="telnet"), "$.hosts[0].access[0].protocol"),
        (lambda d: d["hosts"][0]["interfaces"][0].update(ip="300.1.1.1"), "$.hosts[0].interfaces[0].ip"),
        (lambda d: d["hosts"][0]["interfaces"][0].update(mac="zz"), "$.hosts[0].interfaces[0].mac"),
        (
            lambda d: d["artifact_texts"].append({"artifact": "x", "slot": "y", "body": ""}),
            "$.artifact_texts[2]",
        ),
        (
            lambda d: d["artifact_texts"][0].update(body="# ok\nProxyCommand /bin/sh"),
            "$.artifact_texts[0].body",
        ),
        (
            lambda d: d["artifact_texts"][1].update(body="Host *\n    ProxyCommand /bin/sh"),
            "$.artifact_texts[1].body",
        ),
        (lambda d: d["settings"].update({"lock.default_state": "UNLOCKED"}), "$.settings"),
        (lambda d: d["hosts"][0]["sources"]["role"].update(kind="guess"), "$.hosts[0].sources.role.kind"),
        (lambda d: d["lock_audit"][0].update(source="elsewhere"), "$.lock_audit[0].source"),
        (lambda d: d["hosts"].append(copy.deepcopy(d["hosts"][0])), "$.hosts[1].name"),
    ],
    ids=lambda x: x if isinstance(x, str) else "",
)
def test_structural_rules(mutate, path):
    doc = snapshot.normalize(minimal())
    mutate(doc)
    assert path in [i.path for i in snapshot.validate(doc)]


def test_non_document_inputs():
    assert [i.path for i in snapshot.validate([])] == ["$"]
    assert snapshot.validate({}) != []


def test_snapshot_module_is_stdlib_only():
    import ast

    tree = ast.parse((REPO / "src" / "msm_inventory" / "snapshot.py").read_text(encoding="utf-8"))
    mods = {a.name.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.Import) for a in n.names}
    mods |= {n.module.split(".")[0] for n in ast.walk(tree) if isinstance(n, ast.ImportFrom) and n.module}
    import sys

    assert mods <= set(sys.stdlib_module_names) | {"msm_inventory", "__future__"}, mods


# ------------------------------ B4B5:c1 comment lines and artifact-text grammar

NOT_COMMENTS = ["Match all", "    ProxyCommand none", "X = 1", "import os", "  - name: x", "", " # x"]


@pytest.mark.parametrize("line", NOT_COMMENTS)
def test_every_comment_list_refuses_a_line_without_a_hash(line):
    doc = snapshot.normalize(minimal())
    doc["groups"][0]["ssh_comment"] = ["# ok", line]
    doc["hosts"][0]["artifacts"]["ssh_config"]["comment_before"] = ["# ok", line]
    doc["hosts"][0]["artifacts"]["ssh_sudo"] = {"sort_order": 1, "names": [], "comment_before": [line]}
    paths = {i.path for i in snapshot.validate(doc)}
    assert "$.groups[0].ssh_comment[1]" in paths
    assert "$.hosts[0].artifacts.ssh_config.comment_before[1]" in paths
    assert "$.hosts[0].artifacts.ssh_sudo.comment_before[0]" in paths


@pytest.mark.parametrize(
    "slot",
    [
        ("ssh_config", "header"),
        ("lock_registry", "header"),
        ("lock_registry", "exceptions_comment"),
        ("ssh_sudo", "password_login_comment"),
        ("llm_registry", "header"),
    ],
)
@pytest.mark.parametrize("line", NOT_COMMENTS)
def test_comment_slots_refuse_non_comment_lines(slot, line):
    doc = snapshot.normalize(minimal())
    doc["artifact_texts"] = [{"artifact": slot[0], "slot": slot[1], "body": "# ok\n" + line}]
    issues = snapshot.validate(doc)
    if slot[1] == "header" and slot[0] in ("llm_registry", "lock_registry") and line == "":  # B10-D2, B16-D1
        assert issues == []
        return
    assert [i.path for i in issues] == ["$.artifact_texts[0].body"], issues


@pytest.mark.parametrize(
    "body",
    [
        "Host *\n    ProxyCommand none",
        "Host *\nMatch all",
        "Host x\n    User svcuser",
        "# c\nHost *",
        "Host *\n    User  svcuser",
        "Host *\n  User svcuser",
        "Host *\n    User svcuser x",
        "Host *\n    User svcuser\n",
    ],
)
def test_ssh_defaults_slot_follows_the_renderer_grammar(body):
    doc = snapshot.normalize(minimal())
    doc["artifact_texts"][1]["body"] = body
    assert [i.path for i in snapshot.validate(doc)] == ["$.artifact_texts[1].body"]


def test_an_empty_comment_slot_is_allowed():
    doc = snapshot.normalize(minimal())
    doc["artifact_texts"].append({"artifact": "llm_registry", "slot": "header", "body": ""})
    assert snapshot.validate(doc) == []


def test_groups_carry_the_ssh_blank_line_layout():
    """B4B5:r6 - the blank line between a group comment and its first host is stored (default: present)."""
    doc = snapshot.normalize(minimal())
    assert all(g["ssh_blank_after_comment"] is True for g in doc["groups"])
    doc["groups"][0]["ssh_blank_after_comment"] = False
    assert snapshot.validate(doc) == []
    doc["groups"][0]["ssh_blank_after_comment"] = "no"
    assert [i.path for i in snapshot.validate(doc)] == ["$.groups[0].ssh_blank_after_comment"]


@pytest.mark.parametrize("line", ["#nospace", "##", "# trailing ", "# "])
def test_ssh_sudo_comments_follow_the_ssh_sudo_parser_rule(line):
    """Issue #14 (I14:r1): an ssh_sudo comment line the ssh-sudo parser cannot round-trip ('#' alone or
    '# ...' without trailing whitespace) is refused on import too, not only by the API write."""
    doc = snapshot.normalize(minimal())
    entry = {"sort_order": 1, "names": [], "comment_before": ["# ok", line]}
    doc["hosts"][0]["artifacts"]["ssh_sudo"] = entry
    issues = snapshot.validate(doc)
    assert [i.path for i in issues] == ["$.hosts[0].artifacts.ssh_sudo.comment_before[1]"]
    doc["hosts"][0]["artifacts"]["ssh_sudo"]["comment_before"] = ["# ok", "#"]
    assert snapshot.validate(doc) == []


def test_server_groups_artifact_comments_must_be_empty():
    """B6:c1b - a '#' line in Markdown is a heading, not an inert comment: never stored for the vault."""
    doc = snapshot.normalize(minimal())
    doc["hosts"][0]["artifacts"]["server_groups"] = {
        "sort_order": 10,
        "names": [],
        "comment_before": ["## x"],
    }
    paths = {i.path for i in snapshot.validate(doc)}
    assert "$.hosts[0].artifacts.server_groups.comment_before" in paths
    doc["hosts"][0]["artifacts"]["server_groups"]["comment_before"] = []
    assert snapshot.validate(doc) == []


# ---------------------------------------------------------------- B7 rework: closed key sets (s1, i1, d1)

SQL_KEY = "port) VALUES ($1, $2, $3, 2222) --"


def _full() -> dict:
    """minimal() plus one of every nested object, so every closed key set is exercised."""
    doc = minimal()
    h = doc["hosts"][0]
    h["interfaces"][0].update({"dhcp": True, "reservation": False, "sources": {}})
    h["access"][0]["attributes"] = {"jump": "none"}
    h["hardware"] = {"cpu": "example-cpu-1", "attributes": {}, "sources": {}}
    h["os"] = {"os_name": "example-os", "attributes": {}, "sources": {}}
    h["storage"] = [{"mount": "/srv", "ord": 0, "attributes": {}, "sources": {}}]
    h["doc_links"] = [{"kind": "vault", "target": "Server-Groups.md#mr-alpha", "title": "mr-alpha"}]
    h["events"] = [{"kind": "note", "ord": 0, "detail": {}, "action": "x"}]
    doc["services"][0]["sources"] = {}
    return doc


CLOSED = {
    "top": lambda d: d,
    "group": lambda d: d["groups"][0],
    "group.vault": lambda d: next(g for g in d["groups"] if g["vault"])["vault"],
    "host": lambda d: d["hosts"][0],
    "interface": lambda d: d["hosts"][0]["interfaces"][0],
    "access": lambda d: d["hosts"][0]["access"][0],
    "artifact": lambda d: d["hosts"][0]["artifacts"]["ssh_config"],
    "lock": lambda d: d["hosts"][0]["lock"],
    "hardware": lambda d: d["hosts"][0]["hardware"],
    "os": lambda d: d["hosts"][0]["os"],
    "storage": lambda d: d["hosts"][0]["storage"][0],
    "llm": lambda d: d["hosts"][0]["llm"],
    "vault_row": lambda d: d["hosts"][0]["vault_row"],
    "doc_link": lambda d: d["hosts"][0]["doc_links"][0],
    "event": lambda d: d["hosts"][0]["events"][0],
    "source": lambda d: d["hosts"][0]["sources"]["role"],
    "service": lambda d: d["services"][0],
    "exception": lambda d: d["lock_exceptions"][0],
    "lane": lambda d: d["lock_exceptions"][0]["lanes"][0],
    "audit": lambda d: d["lock_audit"][0],
    "artifact_text": lambda d: d["artifact_texts"][0],
    "entity_type": lambda d: d["entity_types"][0],
}


def test_the_full_inline_document_is_valid():
    assert snapshot.validate(snapshot.normalize(_full())) == []


@pytest.mark.parametrize(
    "key", [SQL_KEY, "host_id", "created_at", "zz_extra"], ids=["sql", "host_id", "created_at", "extra"]
)
@pytest.mark.parametrize("where", sorted(CLOSED))
def test_an_unknown_key_in_any_object_is_refused_without_echoing_it(where, key):
    doc = snapshot.normalize(_full())
    CLOSED[where](doc)[key] = 22
    issues = snapshot.validate(doc)
    assert any(i.kind == "unknown_key" for i in issues), issues
    assert all(key not in i.path + i.reason for i in issues)


@pytest.mark.parametrize(
    ("mutate", "path"),
    [
        (lambda d: d["services"][0].pop("kind"), "$.services[0].kind"),
        (lambda d: d["hosts"][0]["doc_links"][0].pop("target"), "$.hosts[0].doc_links[0].target"),
        (lambda d: d["hosts"][0]["doc_links"][0].pop("kind"), "$.hosts[0].doc_links[0].kind"),
        (lambda d: d["hosts"][0]["events"][0].pop("kind"), "$.hosts[0].events[0].kind"),
        (lambda d: d["lock_exceptions"][0]["lanes"][0].pop("keys"), "$.lock_exceptions[0].lanes[0].keys"),
        (
            lambda d: d["lock_exceptions"][0]["lanes"][0].update(host="alpha"),
            "$.lock_exceptions[0].lanes[0].host",
        ),
        (lambda d: d["services"][0].update(host="alpha"), "$.services[0].host"),
    ],
    ids=[
        "service-kind",
        "link-target",
        "link-kind",
        "event-kind",
        "lane-keys",
        "lane-alias",
        "service-alias",
    ],
)
def test_required_keys_and_host_references_by_name_only(mutate, path):
    doc = snapshot.normalize(_full())
    mutate(doc)
    assert path in {i.path for i in snapshot.validate(doc)}


def test_access_attributes_follow_the_attribute_rules():
    doc = snapshot.normalize(_full())
    doc["hosts"][0]["access"][0]["attributes"] = {"Bad Key": "x"}
    assert "$.hosts[0].access[0].attributes" in {i.path for i in snapshot.validate(doc)}


def test_normalize_drops_empty_optional_slots_like_the_export():
    """B7:d1 - dhcp/reservation null, empty access attributes and repo_url null mean the same as absent."""
    doc = _full()
    nic = doc["hosts"][0]["interfaces"][0]
    nic["dhcp"], nic["reservation"] = None, None
    doc["hosts"][0]["access"][0]["attributes"] = {}
    doc["services"][0]["repo_url"] = None
    out = snapshot.normalize(doc)
    assert (
        "dhcp" not in out["hosts"][0]["interfaces"][0]
        and "reservation" not in out["hosts"][0]["interfaces"][0]
    )
    assert "attributes" not in out["hosts"][0]["access"][0]
    assert "repo_url" not in out["services"][0]


@pytest.mark.parametrize("key", ["dhcp", "reservation"])
def test_dhcp_and_reservation_are_booleans(key):
    doc = snapshot.normalize(_full())
    doc["hosts"][0]["interfaces"][0][key] = "yes"
    assert f"$.hosts[0].interfaces[0].{key}" in {i.path for i in snapshot.validate(doc)}


@pytest.mark.parametrize("key", ["default_state", "version", "hosts", "exceptions"])
def test_registry_words_are_reported_as_lock_extra_and_exception_keys(key):
    """B10:k1."""
    doc = snapshot.normalize(_full())
    doc["hosts"][0]["lock"]["extra"] = {key: "x"}
    doc["lock_exceptions"][0]["fields"] = {key: "x"}
    paths = {(i.path, i.kind) for i in snapshot.validate(doc)}
    assert (f"$.hosts[0].lock.extra.{key}", "registry_key") in paths
    assert (f"$.lock_exceptions[0].fields.{key}", "registry_key") in paths


# ---------------------------------------------------------------- B11-D1 (TFIX): long event details


def test_event_details_take_notes_up_to_16384_and_other_texts_keep_2000():
    import copy as _copy

    from msm_inventory import snapshot as _snapshot

    fix = REPO / "tests" / "fixtures" / "synthetic" / "expected_snapshot.json"
    doc = _copy.deepcopy(json.loads(fix.read_text(encoding="utf-8")))
    host = next(h for h in doc["hosts"] if h["events"])
    note = ("note text " * 2000)[:16384]
    host["events"][0]["detail"] = {"path": "history.changes", "item": {"detail": note}}
    assert _snapshot.validate(doc) == []
    host["events"][0]["detail"]["item"]["detail"] = note + "x"
    issues = _snapshot.validate(doc)
    assert [i.kind for i in issues] == ["note"] and "16384" in issues[0].reason
    host["events"][0]["detail"]["item"]["detail"] = "short"
    host["events"][0]["action"] = ("act " * 600)[:2001]
    assert [i.kind for i in _snapshot.validate(doc)] == ["text"]


# ---------------------------------------------------------------- B16-D1 (b): multi-line journal text


def _audit_doc(**line) -> dict:
    doc = minimal()
    doc["lock_audit"][0]["line"].update(line)
    return snapshot.normalize(doc)


@pytest.mark.parametrize("key", ["authorization", "task", "previous_task", "note"])
def test_b16_d1_a_free_text_audit_value_may_hold_line_feeds(key):
    assert snapshot.validate(_audit_doc(**{key: "first line\nsecond line"})) == []


@pytest.mark.parametrize("key", ["ts", "action", "host", "by", "previous_state", "exception_id"])
def test_b16_d1_identifier_audit_values_stay_single_line(key):
    issues = snapshot.validate(_audit_doc(**{key: "a\nb"}))
    assert [i.path for i in issues] == [f"$.lock_audit[0].line.{key}"]


def test_b16_d1_other_control_characters_stay_refused_in_audit_text():
    issues = snapshot.validate(_audit_doc(authorization="a\x07b"))
    assert [i.path for i in issues] == ["$.lock_audit[0].line.authorization"]
