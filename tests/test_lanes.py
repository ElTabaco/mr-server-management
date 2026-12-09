"""T24A: msm_inventory.lanes - the ONLY lane implementation (plan 1.6 lane rule, p5)."""

import copy
import json
from pathlib import Path

import pytest

from msm_inventory import lanes

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
HOSTS = {h["name"]: [h["name"], *h["aliases"], h["ip"]] for h in DATASET["hosts"]}
EXC = {e["id"]: e["fields"] for e in DATASET["exceptions"]}


def test_review_exception_has_a_preferred_and_a_fallback_lane():
    assert lanes.lanes(EXC["example-review"], HOSTS) == [
        {
            "lane": "preferred",
            "host": "mr-beta-server",
            "keys": ["preferred_for_review", "preferred_url", "preferred_model"],
        },
        {
            "lane": "fallback",
            "host": "mr-delta-server",
            "keys": ["fallback_for_review", "fallback_url", "fallback_model"],
        },
    ]


def test_fallback_lane_is_found_through_an_alias_in_the_url_alone():
    fields = {k: v for k, v in EXC["example-review"].items() if k != "fallback_for_review"}
    got = lanes.lanes(fields, HOSTS)
    assert {"lane": "fallback", "host": "mr-delta-server", "keys": ["fallback_url", "fallback_model"]} in got


def test_a_host_key_makes_the_whole_exception_the_main_lane():
    assert lanes.lanes(EXC["example-inference"], HOSTS) == [
        {"lane": "main", "host": "mr-delta-server", "keys": ["host", "url", "purpose"]}
    ]


def test_an_exception_naming_no_host_has_no_lane_and_is_left_untouched():
    general = EXC["example-general"]
    before = copy.deepcopy(general)
    assert lanes.lanes(general, HOSTS) == []
    assert general == before
    review = EXC["example-review"]
    before = copy.deepcopy(review)
    lanes.lanes(review, HOSTS)
    assert review == before


@pytest.mark.parametrize(
    ("value", "linked"),
    [
        ("mr-delta", True),  # alias
        ("192.0.2.21", True),  # IP
        ("http://mr-delta-server:8080/v1", True),
        ("https://delta-server.invalid/", True),  # FQDN of an alias
        ("http://192.0.2.21/", True),
        ("http://192.0.2.210/", False),  # longer IP
        ("http://192.0.2.21.example.invalid/", False),  # an IP is never an FQDN label
        ("http://mr-delta-server-old/", False),
        ("http://not-mr-delta/", False),
        ("mr-delta-server is the host", False),  # free text is not a value match
        ("MR-DELTA", False),  # a plain value must be equal
        ("http://MR-DELTA:8080/", True),  # the host part of a URL is case-insensitive
        ("http://[2001:db8::1", False),  # malformed URL never raises
    ],
)
def test_value_matching(value, linked):
    got = lanes.lanes({"host": value}, HOSTS)
    assert (got == [{"lane": "main", "host": "mr-delta-server", "keys": ["host"]}]) is linked


def test_a_prefix_is_a_lane_only_with_two_keys_and_a_lane_suffix():
    # one key with the prefix -> main; two keys but no lane suffix -> main
    assert lanes.lanes({"preferred_for_review": "mr-beta"}, HOSTS)[0]["lane"] == "main"
    assert lanes.lanes({"backup_host": "mr-beta", "backup_note": "x"}, HOSTS)[0]["lane"] == "main"
    assert lanes.lanes({"backup_host": "mr-beta", "backup_model": "m"}, HOSTS) == [
        {"lane": "backup", "host": "mr-beta-server", "keys": ["backup_host", "backup_model"]}
    ]


def test_an_exact_url_host_beats_an_fqdn_match():
    hosts = {"mr-a": ["mr-a"], "mr-a.lab": ["mr-a.lab"]}
    assert lanes.linked_host("http://mr-a.lab:8080/", hosts) == "mr-a.lab"
    assert lanes.linked_host("http://mr-a.example.invalid/", hosts) == "mr-a"


def test_non_string_values_never_link():
    assert lanes.lanes({"hosts": ["mr-beta-server"], "all": True, "n": None}, HOSTS) == []
