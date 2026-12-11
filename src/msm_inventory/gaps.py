"""Gap report (plan 1.9, A2, s3; T36). Stdlib only.

compute(doc, host=None) -> [{host, entity_type, gap, fact}] sorted by host, gap, fact, for an msm-snapshot/2
document whose `entity_types` carry the catalogue (the database export does):
- gap "missing": a required_facts entry of the host's entity type that the host lacks - the reporting.gaps
  rule (0004, 0006): hardware.<k> / os.<k> = the column is null and attributes has no key k; interface.<k> =
  no interface with column k set or attribute k; storage>=N = fewer than N volumes; storage.<k> (P2-D8) = a
  volume without column k or attribute k (a host without volumes: storage>=N reports it); disk>=N (P2-D8) =
  fewer than N disks; anything else (service.<k>) is never missing. tests/test_gaps_parity.py keeps both
  equal.
- gap "unsourced": a set value without a provenance entry (sources.fact_keys): host facts and attributes as
  `<key>`, hardware/os as `hardware.<key>` / `os.<key>`, interfaces as `interface[<ifname|ip|#n>].<key>`,
  storage volumes as `storage[<#n>].<key>`, disks as `disk[<name|#n>].<key>`. The database refuses these in
  the fact tables (msm_require_sources) but not in host; an imported or hand-made document may have them
  anywhere.
Open conflicts (plan 1.9) have no stored form yet: survey-ingest reports them when it runs.
"""

from __future__ import annotations

from msm_inventory import sources
from msm_inventory.snapshot import DISK_KEYS, HW_KEYS, OS_KEYS, STORAGE_KEYS

__all__ = ["compute"]


def _present(row: dict | None, key: str) -> bool:
    if not row:
        return False
    return row.get(key) is not None or key in (row.get("attributes") or {})


def _missing(host: dict, fact: str) -> bool:
    kind, _, key = fact.partition(".")
    if kind == "hardware":
        return not _present(host.get("hardware"), key)
    if kind == "os":
        return not _present(host.get("os"), key)
    if kind == "interface":
        return not any(_present(n, key) for n in host.get("interfaces") or [])
    if fact.startswith("storage>="):
        return len(host.get("storage") or []) < int(fact[len("storage>=") :])
    if kind == "storage":  # P2-D8: EVERY volume has it (no volume: storage>=N answers)
        return not all(_present(v, key) for v in host.get("storage") or [])
    if fact.startswith("disk>="):
        return len(host.get("disks") or []) < int(fact[len("disk>=") :])
    return False


def _unsourced(prefix: str, row: dict | None, facts: tuple) -> list[str]:
    if not row:
        return []
    have = row.get("sources") or {}
    return [f"{prefix}{k}" for k in sources.fact_keys(row, facts) if k not in have]


def _host_unsourced(host: dict) -> list[str]:
    out = _unsourced("", host, sources.HOST_FACTS)
    out += _unsourced("hardware.", host.get("hardware"), HW_KEYS)
    out += _unsourced("os.", host.get("os"), OS_KEYS)
    for i, nic in enumerate(host.get("interfaces") or []):
        label = nic.get("ifname") or nic.get("ip") or f"#{i}"
        out += _unsourced(f"interface[{label}].", nic, sources.NIC_FACTS)
    for i, vol in enumerate(host.get("storage") or []):
        out += _unsourced(f"storage[#{i}].", vol, STORAGE_KEYS)
    for i, disk in enumerate(host.get("disks") or []):
        out += _unsourced(f"disk[{disk.get('name') or f'#{i}'}].", disk, DISK_KEYS)
    return out


def compute(doc: dict, host: str | None = None) -> list[dict]:
    types = {t.get("name"): t for t in doc.get("entity_types") or []}
    out = []
    for h in doc.get("hosts") or []:
        if host is not None and h.get("name") != host:
            continue
        et = h.get("entity_type")
        required = (types.get(et) or {}).get("required_facts") or []
        row = {"host": h.get("name"), "entity_type": et}
        out += [{**row, "gap": "missing", "fact": f} for f in required if _missing(h, f)]
        out += [{**row, "gap": "unsourced", "fact": f} for f in _host_unsourced(h)]
    return sorted(out, key=lambda g: (g["host"], g["gap"], g["fact"]))
