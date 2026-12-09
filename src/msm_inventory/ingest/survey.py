"""msm-survey/1 lines -> typed facts of one host (plan 1.9, T37 format; T38). Stdlib only.

parse(text, host) -> Survey(facts, ref, at, ignored, other):
- facts = {"hardware": {col: v}, "os": {col: v}, "interfaces": [{ifname, ip, mac}], "storage": [{mount, fs,
  size_bytes, export_rule}]} - null values dropped; hardware `product` -> `model`; storage `size_mb` ->
  size_bytes; an `export` line sets export_rule of the volume whose mount is its path.
- ref = `survey:<host>@<at>` (the source of every fact); lines without the msm-survey/1 format are counted in
  `ignored`; kinds that are not facts of these tables (service, listen, container) are counted in `other`.
- a line of another host, a bad `at` or a line that is not JSON -> SurveyError (nothing is ingested).

plan(host_doc, facts, prefer_survey) -> Plan(changes, conflicts, body): per fact - stored value absent -> set;
equal -> nothing; different -> a conflict (stored value and its source kind kept) unless prefer_survey, then
set and re-stamped. body = the API writes: {"facts": PUT /v1/hosts/{name}/facts body, "interfaces": the full
interface list for PATCH /v1/hosts/{name} or None}.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field

FORMAT = "msm-survey/1"
HW_KEYS = ("vendor", "model", "cpu", "cpu_cores", "memory_mb", "arch")
OS_KEYS = ("os_name", "os_version", "kernel", "arch")
NIC_KEYS = ("ifname", "ip", "mac")
UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
OTHER_KINDS = ("service", "listen", "container")


class SurveyError(ValueError):
    """The survey file cannot be ingested. Messages carry line numbers, never a value."""


@dataclass
class Survey:
    facts: dict
    ref: str
    at: str
    ignored: int = 0
    other: dict = field(default_factory=dict)


@dataclass
class Plan:
    changes: list  # (path, old, new)
    conflicts: list  # (path, old, old source kind, new)
    body: dict


def _clean(facts: object, keys: tuple, rename: dict | None = None) -> dict:
    if not isinstance(facts, dict):
        return {}
    out = {}
    for k, value in facts.items():
        k = (rename or {}).get(k, k)
        if k in keys and value is not None:
            out[k] = value
    return out


def parse(text: str, host: str) -> Survey:  # noqa: C901 - one branch per survey kind
    facts: dict = {"hardware": {}, "os": {}, "interfaces": [], "storage": []}
    at, ignored, other, exports = None, 0, {}, {}
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        try:
            line = json.loads(raw)
        except ValueError:
            raise SurveyError(f"line {n}: not JSON") from None
        if not isinstance(line, dict) or line.get("format") != FORMAT:
            ignored += 1
            continue
        if line.get("host") != host:
            raise SurveyError(f"line {n}: the survey is of another host")
        if not isinstance(line.get("at"), str) or not UTC_RE.fullmatch(line["at"]):
            raise SurveyError(f"line {n}: `at` must be YYYY-MM-DDTHH:MM:SSZ")
        at = at or line["at"]
        kind, data = line.get("kind"), line.get("facts")
        if kind == "hardware":
            facts["hardware"].update(_clean(data, HW_KEYS, {"product": "model"}))
        elif kind == "os":
            facts["os"].update(_clean(data, OS_KEYS))
        elif kind == "interface":
            nic = _clean(data, NIC_KEYS)
            if nic:
                facts["interfaces"].append(nic)
        elif kind == "storage":
            vol = _clean(data, ("mount", "fs", "size_mb", "export_rule", "purpose"))
            if "size_mb" in vol:
                size = vol.pop("size_mb")
                if isinstance(size, int) and not isinstance(size, bool) and size > 0:
                    vol["size_bytes"] = size * 1024 * 1024
            if vol.get("mount"):
                facts["storage"].append(vol)
        elif kind == "export":
            path, rule = (data or {}).get("path"), (data or {}).get("rule")
            if isinstance(path, str) and isinstance(rule, str):
                exports[path] = rule
        else:
            other[kind] = other.get(kind, 0) + 1
    if at is None:
        raise SurveyError("no msm-survey/1 line")
    for vol in facts["storage"]:
        if vol["mount"] in exports and "export_rule" not in vol:
            vol["export_rule"] = exports[vol["mount"]]
    return Survey(facts=facts, ref=f"survey:{host}@{at}", at=at, ignored=ignored, other=other)


def _kind(sources: dict | None, key: str) -> str | None:
    src = (sources or {}).get(key)
    return src.get("kind") if isinstance(src, dict) else None


def _compare(path, old, old_kind, new, prefer, changes, conflicts) -> bool:
    """True = write NEW."""
    if old is None:
        changes.append((path, None, new))
        return True
    if old == new:
        return False
    if prefer:
        changes.append((path, old, new))
        return True
    conflicts.append((path, old, old_kind, new))
    return False


def plan(host: dict, facts: dict, source: dict, prefer: bool) -> Plan:  # noqa: C901
    changes: list = []
    conflicts: list = []
    body: dict = {"facts": {}, "interfaces": None}
    for key in ("hardware", "os"):
        stored = host.get(key) or {}
        part: dict = {}
        for col, new in facts[key].items():
            if _compare(
                f"{key}.{col}",
                stored.get(col),
                _kind(stored.get("sources"), col),
                new,
                prefer,
                changes,
                conflicts,
            ):
                part[col] = new
        if part:
            body["facts"][key] = {**part, "sources": dict.fromkeys(part, source)}
    stored_vols = host.get("storage") or []
    volumes = [{k: v for k, v in vol.items() if k not in ("ord", "attributes")} for vol in stored_vols]
    vol_changed = False
    for new in facts["storage"]:
        cur = next((v for v in volumes if v.get("mount") == new["mount"]), None)
        if cur is None:
            cur = {"mount": new["mount"], "sources": {"mount": source}}
            volumes.append(cur)
            changes.append((f"storage[{new['mount']}]", None, "new volume"))
            vol_changed = True
        for col, value in new.items():
            if col == "mount":
                continue
            path = f"storage[{new['mount']}].{col}"
            if _compare(
                path, cur.get(col), _kind(cur.get("sources"), col), value, prefer, changes, conflicts
            ):
                cur[col] = value
                cur.setdefault("sources", {})[col] = source
                vol_changed = True
    if vol_changed:
        body["facts"]["storage"] = volumes
    nics = [dict(n) for n in host.get("interfaces") or []]
    nic_changed = False
    for new in facts["interfaces"]:
        cur = next((n for n in nics if new.get("ip") and n.get("ip") == new["ip"]), None)
        if cur is None:
            cur = next((n for n in nics if new.get("ifname") and n.get("ifname") == new["ifname"]), None)
        if cur is None:
            nics.append({**new, "sources": dict.fromkeys(new, source)})
            changes.append(("interfaces[new]", None, new.get("ip") or new.get("ifname")))
            nic_changed = True
            continue
        label = cur.get("ip") or cur.get("ifname")
        for col, value in new.items():
            path = f"interfaces[{label}].{col}"
            if _compare(
                path, cur.get(col), _kind(cur.get("sources"), col), value, prefer, changes, conflicts
            ):
                cur[col] = value
                cur.setdefault("sources", {})[col] = source
                nic_changed = True
    if nic_changed:
        body["interfaces"] = nics
    return Plan(changes=changes, conflicts=conflicts, body=body)
