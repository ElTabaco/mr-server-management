"""msm-survey/1 lines -> typed facts of one host (plan 1.9, T37 format; T38; B16:s1/s2). Stdlib only.

parse(text, host) -> Survey(facts, ref, at, ignored, other) - STRICT (B16:s2), the output of a surveyed host
is untrusted:
- the file is at most MAX_BYTES, a line at most MAX_LINE characters, at most MAX_ITEMS interface / storage /
  export lines each; a line that is no JSON (or nested too deep) refuses the file;
- a line without the msm-survey/1 format is counted in `ignored`; a line of another host refuses the file;
  `at` must be a real UTC second (YYYY-MM-DDTHH:MM:SSZ) not later than now + AT_SKEW;
- `kind` is one of KINDS; any other kind (or a non-text kind) is counted as `unknown` and never printed;
  `facts` must be an object;
- every kept fact has the column's type: text passes validate.check_text (single line, no control character)
  and has no secret shape; integers are positive; ip is ADDRESS[/PREFIX] that ipaddress reads (the prefix of
  `ip -o -4 addr` is dropped); mac is a link address of 1-20 hex pairs joined by colons (P2-D7 B2). A broken
  rule refuses the file: `line N: <rule>`, never the value. Two exceptions skip and count instead (P2-D7 B3):
  a storage line with a secret-shaped value (`flagged-storage`) and a link address that is not 6 bytes (the
  interface is kept without mac, `non-ethernet-mac`); a flagged hardware / os value still refuses the file.
- facts = {"hardware": {col: v}, "os": {col: v}, "interfaces": [{ifname, ip, mac}], "storage": [{mount, fs,
  size_bytes, export_rule}]} - null values dropped; hardware `product` -> `model`; storage `size_mb` ->
  size_bytes; an `export` line sets export_rule of the volume whose mount is its path.
- interfaces (B16:s1): loopback (ifname lo, 127.0.0.0/8, ::1), virtual interfaces (VIRTUAL_PREFIXES:
  container bridges, veth, CNI, flannel, tunnels sit/ip6tnl/gre, ...) and interfaces without an address are
  NOT facts; they are counted in `other` as loopback / virtual-interface / interface-without-address. An
  all-zero link address of any length is no address (mac dropped).
- identity (P2-D7 B1): the os line's `device_hostname` (host-survey.sh: `uname -n`) and every non-loopback
  surveyed address are kept in Survey.device_hostname / Survey.addresses (never facts). identity(host_doc,
  survey) is None when the stored primary IP is among the surveyed addresses and, when the host has a
  stored device_hostname, the surveyed one equals it (case-insensitive); else the reason (no value).
- kinds that are not facts of these tables (service, listen, container) are counted in `other`.
- ref = `survey:<host>@<at>` (the source of every fact).

plan(host_doc, facts, source, prefer_survey) -> Plan(changes, conflicts, body): per fact - stored value
absent -> set; equal -> nothing; different -> a conflict (stored value and its source kind kept) unless
prefer_survey, then set and re-stamped. Interfaces are matched by address (ipaddress objects), then by
ifname: a surveyed address that is the stored primary address sets ifname / mac on that interface.
body = ONE write (B16:s1):
PUT /v1/hosts/{name}/facts with hardware / os / storage and, when changed, the full `interfaces` list - the
API applies it in one transaction, so a refusal leaves nothing written.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from dataclasses import dataclass, field

from msm_inventory import secret_guard, validate

FORMAT = "msm-survey/1"
HW_KEYS = ("vendor", "model", "cpu", "cpu_cores", "cpu_threads", "memory_mb", "arch")
OS_KEYS = ("os_name", "os_version", "kernel", "arch")
NIC_KEYS = ("ifname", "ip", "mac")
INT_KEYS = ("cpu_cores", "cpu_threads", "memory_mb", "size_mb")
UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
LINK_ADDR_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){0,19}")  # P2-D7 B2: 1-20 bytes (IPoIB: 20)
MAC_BYTES = 6
OTHER_KINDS = ("service", "listen", "container")
KINDS = ("os", "hardware", "interface", "storage", "export", *OTHER_KINDS)
VIRTUAL_PREFIXES = (
    "veth",
    "docker",
    "br-",
    "virbr",
    "cni",
    "flannel",
    "cali",
    "vxlan",
    "tunl",
    "kube-",
    "lxc",
    "podman",
    "dummy",
    # B18:s1 (1): VPN / overlay interfaces carry an address but are no NIC of the host
    "tun",
    "tap",
    "wg",
    "tailscale",
    "zt",
    "cilium",
    "nodelocaldns",
    # P2-D7 B2: IP-in-IP / GRE tunnels (a NAS's sit0 has the 4-byte link address 00:00:00:00)
    "sit",
    "ip6tnl",
    "gre",
)
MAX_BYTES = 1024 * 1024
MAX_LINE = 16384
MAX_ITEMS = 256
AT_SKEW = dt.timedelta(minutes=10)


class SurveyError(ValueError):
    """The survey file cannot be ingested. Messages carry line numbers, never a value."""


@dataclass
class Survey:
    facts: dict
    ref: str
    at: str
    ignored: int = 0
    other: dict = field(default_factory=dict)
    device_hostname: str | None = None
    addresses: set = field(default_factory=set)


@dataclass
class Plan:
    changes: list  # (path, old, new)
    conflicts: list  # (path, old, old source kind, new)
    body: dict


def _text(n: int, key: str, value: object) -> str:
    if not isinstance(value, str):
        raise SurveyError(f"line {n}: {key} must be text or null")
    try:
        validate.check_text(value)
    except validate.ValidationError as exc:
        raise SurveyError(f"line {n}: {key} {exc.reason}") from None
    if secret_guard.is_secret_value(value):
        raise SurveyError(f"line {n}: {key} looks like a secret")
    return value


def _flagged(data: dict) -> bool:
    """A secret-shaped text value in DATA (P2-D7 B3: such a storage line is skipped, never printed)."""
    return any(isinstance(v, str) and secret_guard.is_secret_value(v) for v in data.values())


def _int(n: int, key: str, value: object) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise SurveyError(f"line {n}: {key} must be a positive integer or null")
    return value


def _clean(n: int, facts: dict, keys: tuple, rename: dict | None = None) -> dict:
    out = {}
    for k, value in facts.items():
        k = (rename or {}).get(k, k)
        if k not in keys or value is None:
            continue
        out[k] = _int(n, k, value) if k in INT_KEYS else _text(n, k, value)
    return out


def address(value: object) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    """ADDRESS or ADDRESS/PREFIX -> the address; None when ipaddress cannot read it."""
    if not isinstance(value, str):
        return None
    try:
        return ipaddress.ip_address(value.split("/", 1)[0])
    except ValueError:
        return None


def _count_other(other: dict, reason: str) -> None:
    other[reason] = other.get(reason, 0) + 1


def _nic(n: int, data: dict, other: dict, addresses: set | None = None) -> dict | None:
    nic = _clean(n, data, NIC_KEYS)
    if "ip" in nic:
        ip = address(nic["ip"])
        if ip is None:
            raise SurveyError(f"line {n}: ip is not an address")
        nic["ip"] = str(ip)
    dropped_mac = False
    if "mac" in nic:
        mac = nic.pop("mac").lower()
        if not LINK_ADDR_RE.fullmatch(mac):
            raise SurveyError(f"line {n}: mac is not 1-20 hex pairs joined by colons")
        if mac.count(":") + 1 == MAC_BYTES and not set(mac) <= {"0", ":"}:
            nic["mac"] = mac
        else:  # P2-D7 B2: all zero = no link address (loopback, tunnels); not 6 bytes = no MAC (IPoIB, ...)
            dropped_mac = not set(mac) <= {"0", ":"}
    ifname = nic.get("ifname") or ""
    ip = address(nic.get("ip"))
    if ip is not None and not ip.is_loopback and addresses is not None:
        addresses.add(str(ip))
    if ifname == "lo" or (ip is not None and ip.is_loopback):
        reason = "loopback"
    elif ifname.startswith(VIRTUAL_PREFIXES):
        reason = "virtual-interface"
    elif ip is None:
        reason = "interface-without-address"
    else:
        if dropped_mac:
            _count_other(other, "non-ethernet-mac")
        return nic
    _count_other(other, reason)
    return None


def _at(n: int, value: object) -> str:
    if not isinstance(value, str) or not UTC_RE.fullmatch(value):
        raise SurveyError(f"line {n}: `at` must be YYYY-MM-DDTHH:MM:SSZ")
    try:
        when = dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=dt.UTC)
    except ValueError:
        raise SurveyError(f"line {n}: `at` is not a real UTC time") from None
    if when > dt.datetime.now(dt.UTC) + AT_SKEW:
        raise SurveyError(f"line {n}: `at` lies in the future")
    return value


def _load(n: int, raw: str) -> object:
    if len(raw) > MAX_LINE:
        raise SurveyError(f"line {n}: longer than {MAX_LINE} characters")
    try:
        return json.loads(raw)
    except (ValueError, RecursionError):
        raise SurveyError(f"line {n}: not JSON") from None


def _count(n: int, counts: dict, kind: str) -> None:
    counts[kind] = counts.get(kind, 0) + 1
    if counts[kind] > MAX_ITEMS:
        raise SurveyError(f"line {n}: more than {MAX_ITEMS} {kind} lines")


def parse(text: str, host: str) -> Survey:  # noqa: C901, PLR0912 - one branch per survey kind
    if len(text.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        raise SurveyError(f"the survey file is larger than {MAX_BYTES} bytes")
    facts: dict = {"hardware": {}, "os": {}, "interfaces": [], "storage": []}
    at, ignored, other, exports, counts = None, 0, {}, {}, {}
    device_hostname, addresses = None, set()
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        line = _load(n, raw)
        if not isinstance(line, dict) or line.get("format") != FORMAT:
            ignored += 1
            continue
        if line.get("host") != host:
            raise SurveyError(f"line {n}: the survey is of another host")
        at = at or _at(n, line.get("at"))
        if at != line.get("at"):
            _at(n, line.get("at"))
        kind, data = line.get("kind"), line.get("facts")
        if not isinstance(kind, str) or kind not in KINDS:
            other["unknown"] = other.get("unknown", 0) + 1
            continue
        if not isinstance(data, dict):
            raise SurveyError(f"line {n}: facts must be an object")
        if kind == "hardware":
            facts["hardware"].update(_clean(n, data, HW_KEYS, {"product": "model"}))
        elif kind == "os":
            facts["os"].update(_clean(n, data, OS_KEYS))
            if data.get("device_hostname") is not None:
                device_hostname = _text(n, "device_hostname", data["device_hostname"])
        elif kind == "interface":
            _count(n, counts, kind)
            nic = _nic(n, data, other, addresses)
            if nic:
                facts["interfaces"].append(nic)
        elif kind == "storage":
            _count(n, counts, kind)
            if _flagged(data):
                _count_other(other, "flagged-storage")  # P2-D7 B3: skipped and counted, never printed
                continue
            vol = _clean(n, data, ("mount", "fs", "size_mb"))
            if "size_mb" in vol:
                vol["size_bytes"] = vol.pop("size_mb") * 1024 * 1024
            if vol.get("mount"):
                facts["storage"].append(vol)
        elif kind == "export":
            _count(n, counts, kind)
            exp = _clean(n, data, ("path", "rule"))
            if "path" in exp and "rule" in exp:
                exports[exp["path"]] = exp["rule"]
        else:
            other[kind] = other.get(kind, 0) + 1
    if at is None:
        raise SurveyError("no msm-survey/1 line")
    for vol in facts["storage"]:
        if vol["mount"] in exports:
            vol["export_rule"] = exports[vol["mount"]]
    return Survey(
        facts=facts,
        ref=f"survey:{host}@{at}",
        at=at,
        ignored=ignored,
        other=other,
        device_hostname=device_hostname,
        addresses=addresses,
    )


def identity(host: dict, parsed: Survey) -> str | None:
    """P2-D7 B1: None when PARSED is a survey of HOST (the stored host document), else the reason (no value).
    The stored primary IP must be among the surveyed addresses; a stored device_hostname must equal the
    surveyed one (case-insensitive)."""
    nics = host.get("interfaces") or []
    primary = [address(n.get("ip")) for n in nics if n.get("is_primary")]
    primary = [ip for ip in primary if ip is not None]
    if not primary:
        return "the host has no stored primary IP"
    if not any(str(ip) in parsed.addresses for ip in primary):
        return "the stored primary IP is not among the surveyed addresses"
    stored = host.get("device_hostname")
    if stored and (parsed.device_hostname or "").lower() != stored.lower():
        return "the surveyed device_hostname differs from the stored one"
    return None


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


def _find_nic(nics: list[dict], new: dict) -> dict | None:
    ip = address(new.get("ip"))
    if ip is not None:
        cur = next((n for n in nics if address(n.get("ip")) == ip), None)
        if cur is not None:
            return cur
    return next((n for n in nics if new.get("ifname") and n.get("ifname") == new["ifname"]), None)


def plan(host: dict, facts: dict, source: dict, prefer: bool) -> Plan:  # noqa: C901
    changes: list = []
    conflicts: list = []
    body: dict = {}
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
            body[key] = {**part, "sources": dict.fromkeys(part, source)}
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
        body["storage"] = volumes
    nics = [dict(n) for n in host.get("interfaces") or []]
    nic_changed = False
    for new in facts["interfaces"]:
        cur = _find_nic(nics, new)
        if cur is None:
            nics.append({**new, "sources": dict.fromkeys(new, source)})
            changes.append(("interfaces[new]", None, new.get("ip") or new.get("ifname")))
            nic_changed = True
            continue
        label = cur.get("ip") or cur.get("ifname")
        for col, value in new.items():
            old = cur.get(col)
            if col == "ip" and address(old) == address(value):
                continue
            path = f"interfaces[{label}].{col}"
            if _compare(path, old, _kind(cur.get("sources"), col), value, prefer, changes, conflicts):
                cur[col] = value
                cur.setdefault("sources", {})[col] = source
                nic_changed = True
    if nic_changed:
        body["interfaces"] = nics
    return Plan(changes=changes, conflicts=conflicts, body=body)
