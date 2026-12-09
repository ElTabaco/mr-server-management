"""T21A: msm_inventory.llm_record - the ONLY split/rebuild of an LLM record (plan 1.6, c2-a1)."""

import copy
import datetime as dt
import json
import math

import pytest

from msm_inventory import llm_record, snapshot, yamltags


def full_record() -> dict:
    """Inline tagged record in the layout of the owner's server-registry (B14:g2): server / access /
    hardware / llm / optimization / state mapping / verification / checklist / history (no fixture files)."""
    return yamltags.to_tagged(
        {
            "server": {
                "name": "mr-beta-server",
                "hostname": "mr-beta",
                "address": "192.0.2.20",
                "operating_system": "Debian 13",
                "kernel": "6.12.0",
            },
            "access": {
                "ssh_user": "ops",
                "auth_method": "publickey",
                "credential_ref": None,
                "key_ref": None,
            },
            "hardware": {"cpu": "example-cpu-1", "cpu_threads": 16, "ram": "64 GiB", "gpu": "example-gpu"},
            "llm": {
                "model": "example-model-a",
                "quantization": "Q4_K_M",
                "backend": "llama.cpp",
                "context": 32768,
                "other_parameters": ["--a", "--b"],
                "endpoint": "http://192.0.2.20:8080/v1",
            },
            "optimization": {"objective": "example objective", "benchmark": None},
            "state": {
                "state": "LLM_ACTIVE",
                "llm_active": True,
                "workload_lock": True,
                "authorized_workload": "inference",
                "lock_owner": "ops",
                "lock_reason": "example-task",
                "lock_created_at": "2026-01-10T09:00:00Z",
            },
            "verification": {"last_verified_at": dt.date(2026, 1, 15), "last_verification_result": "ok"},
            "checklist": {"model_installed": True, "benchmark_completed": False, "model_selected": True},
            "history": {
                "changes": [
                    {"at": dt.date(2026, 1, 10), "action": "deploy", "detail": "first"},
                    {"at": dt.date(2026, 1, 15), "action": "tune", "detail": "second"},
                ],
                "failures": [],
                "notes": "free text",
            },
            "last_verified": dt.date(2026, 1, 15),
            "throughput": math.inf,
        }
    )


def small_record() -> dict:
    return yamltags.to_tagged(
        {
            "server": {"name": "delta-server", "address": "192.0.2.21"},
            "llm": {"model": "example-model-b", "context": "32k"},  # str context stays a literal
            "state": {"state": "AVAILABLE", "workload_lock": False},
            "history": {"failures": "none"},
        }
    )


RECORDS = {"full": full_record, "small": small_record}


@pytest.mark.parametrize("name", sorted(RECORDS))
def test_rebuild_of_split_is_the_identical_record_incl_key_order(name):
    record = RECORDS[name]()
    parts = llm_record.split(copy.deepcopy(record))
    back = llm_record.rebuild(parts)
    assert back == record
    assert json.dumps(back) == json.dumps(record)  # key order too


def test_split_shape():
    parts = llm_record.split(full_record())
    assert set(parts) == {"columns", "layout", "checklist", "events"}
    assert parts["columns"]["llm_server"] == {
        "model": "example-model-a",
        "quantization": "Q4_K_M",
        "backend": "llama.cpp",
        "context_length": 32768,
        "endpoint": "http://192.0.2.20:8080/v1",
        "objective": "example objective",
        "state": "LLM_ACTIVE",
        "llm_active": True,
        "authorized_workload": "inference",
        "lock_owner": "ops",
        "lock_reason": "example-task",
    }  # state.workload_lock is a boolean in the owner's tool: it stays literal (the column is text)
    assert parts["columns"]["hardware"] == {"cpu": "example-cpu-1", "gpu": "example-gpu"}
    assert parts["columns"]["os_info"] == {"os_name": "Debian 13", "kernel": "6.12.0"}
    assert parts["checklist"] == {
        "model_installed": True,
        "benchmark_completed": False,
        "model_selected": True,
    }
    assert [(e["kind"], e["ord"], e["action"], e["at_text"]) for e in parts["events"]] == [
        ("llm-history", 0, "deploy", "2026-01-10"),
        ("llm-history", 1, "tune", "2026-01-15"),
    ]
    assert parts["events"][0]["detail"] == {
        "path": "history.changes",
        "item": {"at": {"$yaml": "date", "v": "2026-01-10"}, "action": "deploy", "detail": "first"},
    }


def _refs(node, out):
    if isinstance(node, list):
        for _key, child in node:
            _refs(child, out)
    elif isinstance(node, dict) and "$ref" in node:
        out.append(node["$ref"])
    return out


def test_ref_leaves_point_to_column_map_columns():
    parts = llm_record.split(full_record())
    refs = _refs(parts["layout"], [])
    allowed = set(llm_record.COLUMN_MAP.values()) | {llm_record.CHECKLIST_REF, llm_record.EVENTS_REF}
    assert refs and set(refs) <= allowed
    assert all(r.split(".")[0] in ("llm_server", "hardware", "os_info", "event") for r in refs)


def test_layout_keeps_history_shape_str_vs_list():
    full = dict(llm_record.split(full_record())["layout"])
    small = dict(llm_record.split(small_record())["layout"])
    assert dict(full["history"])["failures"] == {"$ref": llm_record.EVENTS_REF}
    assert dict(small["history"])["failures"] == "none"
    assert dict(full["history"])["notes"] == "free text"


def test_mistyped_values_stay_literal_in_the_layout():
    parts = llm_record.split(small_record())
    assert "context_length" not in parts["columns"]["llm_server"]
    assert dict(dict(parts["layout"])["llm"])["context"] == "32k"


def test_tags_and_literal_lists_survive_and_the_layout_is_a_valid_snapshot_llm():
    parts = llm_record.split(full_record())
    layout = dict(parts["layout"])
    assert layout["last_verified"] == {"$yaml": "date", "v": "2026-01-15"}
    assert layout["throughput"] == {"$yaml": "float", "v": "inf"}
    llm = {
        "record_name": "mr-beta-server",
        "checklist": parts["checklist"],
        "layout": parts["layout"],
        "revision": 1,
    }
    checker = snapshot._Checker()  # noqa: SLF001 - contract check
    snapshot._check_tags(checker, "$.llm", llm)  # noqa: SLF001
    assert checker.issues == []


def test_rebuild_with_changed_columns_reflects_them():
    parts = llm_record.split(full_record())
    parts["columns"]["llm_server"]["state"] = "maintenance"
    parts["checklist"]["benchmark_completed"] = True
    parts["events"].append(
        {"kind": "llm-history", "ord": 2, "detail": {"path": "history.failures", "item": {"at": "x"}}}
    )
    back = llm_record.rebuild(parts)
    assert back["state"]["state"] == "maintenance"
    assert back["checklist"]["benchmark_completed"] is True
    assert back["history"]["failures"] == [{"at": "x"}]


@pytest.mark.parametrize(
    "bad",
    [
        {"x": {"$ref": "llm_server.model"}},
        {"x": [{"$literal": 1}]},
        {"x": {"$events": 1}},
        "not a mapping",
    ],
    ids=repr,
)
def test_reserved_keys_and_bad_shapes_are_refused(bad):
    with pytest.raises(llm_record.RecordError):
        llm_record.split(bad)


def test_rebuild_refuses_unknown_refs():
    with pytest.raises(llm_record.RecordError):
        llm_record.rebuild(
            {"columns": {}, "layout": [["x", {"$ref": "host.name"}]], "checklist": {}, "events": []}
        )


def test_a_checklist_that_is_not_all_booleans_stays_literal():
    parts = llm_record.split({"checklist": {"ok": "yes"}})
    assert parts["checklist"] == {}
    assert llm_record.rebuild(parts) == {"checklist": {"ok": "yes"}}
