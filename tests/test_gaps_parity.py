"""P2-D8: the two gap implementations agree - SQL reporting.gaps (migration 0006, Grafana, msm_gaps_total) and
Python msm_inventory.gaps (/v1/gaps, `inventory gaps`) - on the new entries `disk>=N` and `storage.<k>` and on
the synthetic dataset; and the SQL copy of the RAM / Disk formatter in reporting.hardware / reporting.disks
equals msm_inventory.sizes. Synthetic names and sizes only."""

import copy
import json
from pathlib import Path

import dbseed
import factories as f
import pytest
from test_api_core import RO, bearer, make_client

from msm_inventory import gaps, sizes, snapshot

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
SRC = {"kind": "notes", "ref": "vault:Projects/Server-Groups.md#parity:L1", "at": "2026-12-11T00:00:00Z"}
APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}


def _sql_gaps(conn) -> list[dict]:
    rows = conn.execute("SELECT host, entity_type, gap, fact FROM reporting.gaps").fetchall()
    out = [dict(zip(("host", "entity_type", "gap", "fact"), r, strict=True)) for r in rows]
    return sorted(out, key=lambda g: (g["host"], g["gap"], g["fact"]))


def _py_gaps(client) -> list[dict]:
    doc = client.get("/v1/export", headers=bearer(RO)).json()
    return [g for g in gaps.compute(doc) if g["gap"] == "missing"]


def _disk(size=None, **extra):
    d = {"size_bytes": size, **extra}
    d = {k: v for k, v in d.items() if v is not None}
    return {**d, "sources": dict.fromkeys(d, SRC)}


def _vol(mount, size=None, **attrs):
    v = {"mount": mount, **({"size_bytes": size} if size else {})}
    srcs = dict.fromkeys(v, SRC) | {f"attributes.{k}": SRC for k in attrs}
    return {**v, "attributes": attrs, "sources": srcs}


def _doc() -> dict:
    """EXPECTED with the dataset's real entity types and a spread of disk / volume cases."""
    doc = copy.deepcopy(EXPECTED)
    types = {h["name"]: h["entity_type"] for h in DATASET["hosts"]}
    cases = {
        "mr-alpha-server": ([_disk(512_110_190_592, kind="nvme")], [_vol("/", 500_000_000_000)]),
        "mr-beta-server": ([], [_vol("/", 1_000_000_000), _vol("/data")]),  # no disk, a sizeless volume
        "mr-delta-server": ([_disk(), _disk(4 * 10**12)], []),  # no volume: storage.size_bytes is answered
        "mr-gamma-nas": ([_disk(4 * 10**12), _disk(4 * 10**12), _disk(500 * 10**9)], [_vol("/v", tier="x")]),
    }
    for h in doc["hosts"]:
        h["entity_type"] = types[h["name"]]
        disks, vols = cases.get(h["name"], ([], []))
        h["disks"], h["storage"] = disks, vols
    return doc


@pytest.fixture
def env(fresh_db):
    with f.migrated(fresh_db) as admin:
        dbseed.seed(admin, _doc())
        client = make_client(fresh_db, **APP_ROLE)
        try:
            yield client, admin
        finally:
            client.app.state.db.close()


def test_python_and_sql_gaps_agree_on_the_seeded_profiles(env):
    client, admin = env
    sql = _sql_gaps(admin)
    assert sql == _py_gaps(client)
    facts = {(g["host"], g["fact"]) for g in sql}
    assert ("mr-beta-server", "disk>=1") in facts and ("mr-beta-server", "storage.size_bytes") in facts
    assert ("mr-alpha-server", "disk>=1") not in facts
    assert ("mr-delta-server", "storage.size_bytes") not in facts  # no volume: storage>=1 reports it
    assert ("mr-delta-server", "storage>=1") in facts


@pytest.mark.parametrize(
    "required",
    [
        ["disk>=1"],
        ["disk>=2", "disk>=3"],
        ["storage.size_bytes", "storage.fs", "storage.tier", "storage.mount"],
        ["storage>=2", "hardware.memory_mb", "interface.mac", "os.kernel", "service.name"],
    ],
)
def test_python_and_sql_gaps_agree_for_every_entry_kind(env, required):
    client, admin = env
    admin.execute("UPDATE entity_type SET required_facts = %s WHERE applies_to = 'host'", (required,))
    sql = _sql_gaps(admin)
    assert sql == _py_gaps(client)
    assert sql, "the case must report something"


def test_python_gaps_follow_the_new_rules_on_a_plain_document():
    doc = {
        "entity_types": [{"name": "server", "required_facts": ["disk>=1", "storage.size_bytes"]}],
        "hosts": [
            {"name": "a", "entity_type": "server", "disks": [{"name": "sda"}], "storage": [{"mount": "/"}]},
            {
                "name": "b",
                "entity_type": "server",
                "storage": [{"mount": "/", "attributes": {"size_bytes": 1}}],
            },
        ],
    }
    found = {(g["host"], g["fact"]) for g in gaps.compute(snapshot.normalize(doc)) if g["gap"] == "missing"}
    assert found == {("a", "storage.size_bytes"), ("b", "disk>=1")}


def test_an_unsourced_disk_value_is_a_gap():
    doc = {"hosts": [{"name": "a", "disks": [{"name": "sda", "size_bytes": 5}, {"model": "m"}]}]}
    found = [g["fact"] for g in gaps.compute(snapshot.normalize(doc)) if g["gap"] == "unsourced"]
    assert found == ["disk[#1].model", "disk[sda].name", "disk[sda].size_bytes"]


# ---------------------------------------------------------------- formatter parity (SQL copy == sizes.py)

SIZES = [
    1,
    499_999,
    500_000,
    999_999_999,
    1_000_000_000,
    15_758_000_128,
    499_500_000_000,
    999_499_999_999,
    999_500_000_000,
    1_049_999_999_999,
    1_050_000_000_000,
    4_000_787_030_016,
    19_999_999_999_999,
    123_456_789_012_345,
]
RAM = [1, 457, 1023, 1024, 1075, 1076, 1848, 14745, 125747, 2_000_000]  # ascending
NAMES = [
    f"mr-{g}-{kind}" for kind in ("server", "device") for g in ("alpha", "beta", "gamma", "delta", "epsilon")
]


def test_the_sql_size_text_equals_format_size(fresh_db):
    with f.migrated(fresh_db) as admin:
        hid = f.host(admin, "mr-alpha-server")
        for i, size in enumerate(SIZES):
            f.disk(admin, hid, ord=i, size_bytes=size)
        rows = admin.execute("SELECT size_bytes, size FROM reporting.disks ORDER BY ord").fetchall()
    assert rows == [(s, sizes.format_size(s)) for s in SIZES]


def test_the_sql_ram_text_equals_format_ram(fresh_db):
    with f.migrated(fresh_db) as admin:
        for name, mb in zip(NAMES, RAM, strict=True):
            f.hardware(admin, f.host(admin, name), memory_mb=mb)
        f.host(admin, "mr-omega-server")
        rows = admin.execute(
            "SELECT memory_mb, ram FROM reporting.hardware ORDER BY memory_mb NULLS LAST"
        ).fetchall()
    assert rows == [(mb, sizes.format_ram(mb)) for mb in RAM] + [(None, None)]


@pytest.mark.parametrize(
    "disk_sizes",
    [
        [],
        [None],
        [None, None, 256 * 10**9],
        [4 * 10**12, 4_000_787_030_016, 500 * 10**9],
        [16 * 10**9, 2 * 10**12, 16 * 10**9, None],
        [999_500_000_000, 10**12, 999_400_000_000],
    ],
)
def test_the_sql_disk_summary_equals_format_disks(fresh_db, disk_sizes):
    with f.migrated(fresh_db) as admin:
        hid = f.host(admin, "mr-alpha-server")
        for i, size in enumerate(disk_sizes):
            f.disk(admin, hid, ord=i, size_bytes=size)
        got = admin.execute("SELECT disks FROM reporting.hardware").fetchone()[0]
    assert got == sizes.format_disks([{"size_bytes": s} for s in disk_sizes])


def test_the_hardware_view_reports_totals_and_source_kinds(fresh_db):
    with f.migrated(fresh_db) as admin:
        hid = f.host(admin, "mr-gamma-nas", entity_type="nas")
        f.hardware(admin, hid, memory_mb=9830, sources={"memory_mb": SRC})
        f.disk(admin, hid, size_bytes=4 * 10**12, sources={"size_bytes": SRC})
        f.disk(admin, hid, ord=1, size_bytes=500 * 10**9, attributes={"bridge": "usb"})
        f.storage(admin, hid, mount="/v", size_bytes=3 * 10**12)
        row = admin.execute(
            "SELECT ram, ram_source, disk_count, disk_bytes, disks, disk_source, storage_count,"
            " storage_bytes, storage_source FROM reporting.hardware"
        ).fetchone()
    assert row == (
        "9.6 GiB",
        "notes",
        2,
        4_500_000_000_000,
        "4 TB + 500 GB",
        "import, notes",
        1,
        3 * 10**12,
        "import",
    )
