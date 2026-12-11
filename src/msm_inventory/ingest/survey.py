"""msm-survey/3 lines -> typed facts of one host (plan 1.9, T37 format; T38; B16:s1/s2; P2-D8). Stdlib only.

parse(text, host) -> Survey(facts, ref, at, ignored, other) - STRICT (B16:s2), the output of a surveyed host
is untrusted:
- the file is at most MAX_BYTES, a line at most MAX_LINE characters, at most MAX_ITEMS interface / storage /
  export lines each; a line that is no JSON (or nested too deep) refuses the file;
- format version (P2-D7 R1, P2-D8 A11): both survey scripts print FORMAT (`msm-survey/3`: hardware cpu_cores =
  PHYSICAL cores, cpu_threads = logical CPUs; disks). A `msm-survey/1` line (the scripts before 0.1.1, whose
  cpu_cores counted logical CPUs), a `msm-survey/2` line (0.1.1: no disks) or any other `msm-survey/` version
  refuses the file with a re-survey hint, and so does a
  hardware line with a cpu_cores value but no cpu_threads key (the old meaning under the new label) - after
  migration 0005 such a file would write logical CPUs into cpu_cores again. A line without any msm-survey
  format is counted in `ignored`; a line of another host refuses the file;
  `at` must be a real UTC second (YYYY-MM-DDTHH:MM:SSZ) not later than now + AT_SKEW;
- `kind` is one of KINDS; any other kind (or a non-text kind) is counted as `unknown` and never printed;
  `facts` must be an object;
- every kept fact has the column's type: text passes validate.check_text (single line, no control character)
  and has no secret shape; integers are positive; ip is ADDRESS[/PREFIX] that ipaddress reads (the prefix of
  `ip -o -4 addr` is dropped); mac is a link address of 1-20 hex pairs joined by colons (P2-D7 B2). A broken
  rule refuses the file: `line N: <rule>`, never the value. Exceptions skip and count instead (P2-D7 B3, R7):
  a storage or export line with a secret-shaped value (`flagged-storage` / `flagged-export`; the line number
  and reason are kept in Survey.skipped) and a link address that is not 6 bytes (the interface is kept
  without mac, `non-ethernet-mac`); a flagged hardware / os value still refuses the file.
- facts = {"hardware": {col: v}, "os": {col: v}, "interfaces": [{ifname, ip, mac}], "storage": [{mount, fs,
  size_bytes, export_rule}], "disks": [{name, model, size_bytes, kind, transport, rotational}]} - null values
  dropped; hardware `product` -> `model`; storage `size_mb` (host) / `size_kb` (adb) -> size_bytes; an
  `export` line sets export_rule of the volume whose mount is its path.
- disks (P2-D8): an `lsblk` line (host-survey.sh: the `lsblk -J -b -d` document + mmc_types) or `disk` lines
  (sysfs: host-survey.sh without lsblk, adb-survey.sh's eMMC) -> _disk(); what is no physical disk is counted
  as `excluded-disk` (A5, R8), a disk entry with a secret-shaped value is skipped as `flagged-disk`, one with
  neither a size nor a kind as `unreadable-disk` (R1); an mmc type other than SD / MMC is dropped and
  counted as `invalid-mmc-type`.
- interfaces (B16:s1): loopback (ifname lo, 127.0.0.0/8, ::1), virtual interfaces (VIRTUAL_PREFIXES:
  container bridges, veth, CNI, flannel, tunnels sit/ip6tnl/gre, ...) and interfaces without an address are
  NOT facts; they are counted in `other` as loopback / virtual-interface / interface-without-address. An
  all-zero link address of any length and the broadcast address are no address (mac dropped, R13).
- identity (P2-D7 B1, R5): the os line's `device_hostname` (host-survey.sh: `uname -n`; adb-survey.sh:
  net.hostname, else the device_name setting) and the addresses of the NON-virtual, non-loopback interfaces
  (`ip` and every entry of `addrs`, the interface's full address list, IPv6 included; at most MAX_ADDRS) are
  kept in Survey.device_hostname / Survey.addresses (never facts). identity(host_doc, survey) is None when the
  stored primary IP is among those addresses and, when the host has a stored device_hostname, the surveyed
  one equals it (case-insensitive); else the reason (no value). identity_notice() reports an identity that
  rests on the primary IP alone (no stored device_hostname) together with the surveyed device_hostname.
- kinds that are not facts of these tables (service, listen, container) are counted in `other`.
- ref = `survey:<host>@<at>` (the source of every fact).

plan(host_doc, facts, source, prefer_survey) -> Plan(changes, conflicts, body): per fact - stored value
absent -> set; equal -> nothing; different -> a conflict (stored value and its source kind kept) unless
prefer_survey, then set and re-stamped. Interfaces are matched by address (ipaddress objects), then by
ifname: a surveyed address that is the stored primary address sets ifname / mac on that interface.
Disks: _plan_disks (one replace; A9: a notes-only list is replaced by the measured disks when each notes disk
gets a measured size, else one `disks` conflict - R2). body = ONE write
(B16:s1): PUT /v1/hosts/{name}/facts with hardware / os / storage / disks and, when changed, the full
`interfaces` list - the
API applies it in one transaction, so a refusal leaves nothing written.
"""

from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re
from dataclasses import dataclass, field

from msm_inventory import secret_guard, validate

FORMAT = "msm-survey/3"
FORMAT_FAMILY = "msm-survey/"
LEGACY_FORMAT = "msm-survey/1"
V2_FORMAT = "msm-survey/2"  # the 0.1.1 scripts: no disk lines (P2-D8 A11)
HW_KEYS = ("vendor", "model", "cpu", "cpu_cores", "cpu_threads", "memory_mb", "arch")
OS_KEYS = ("os_name", "os_version", "kernel", "arch")
NIC_KEYS = ("ifname", "ip", "mac")
INT_KEYS = ("cpu_cores", "cpu_threads", "memory_mb", "size_mb", "size_kb")
UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
LINK_ADDR_RE = re.compile(r"[0-9a-f]{2}(?::[0-9a-f]{2}){0,19}")  # P2-D7 B2: 1-20 bytes (IPoIB: 20)
MAC_BYTES = 6
BROADCAST_MAC = "ff:ff:ff:ff:ff:ff"
MAX_ADDRS = 64
OTHER_KINDS = ("service", "listen", "container")
KINDS = ("os", "hardware", "interface", "storage", "export", "disk", "lsblk", *OTHER_KINDS)
# P2-D8 (A5): block devices that are no physical disk - virtual, RAID, optical, network, flash partitions,
# eMMC boot/RPMB areas, the Synology boot flash. Also excluded: lsblk TYPE other than disk, removable without
# a size.
# P2-D8 R8: also ZFS volumes (zd), Ceph RBD, DRBD, persistent memory (pmem, its namespaces), null_blk and - by
# transport - iSCSI LUNs (EXCLUDED_TRANSPORTS).
EXCLUDED_DISK_RE = re.compile(
    r"(?:loop|ram|zram|dm-|md|sr|nbd|mtdblock|zd|rbd|drbd|nullb)[0-9]+|pmem[0-9]+(?:\.[0-9]+)?s?"
    r"|mmcblk[0-9]+(?:boot[0-9]+|rpmb)|synoboot[0-9]*"
)
EXCLUDED_TRANSPORTS = ("iscsi",)
MMC_KINDS = {"SD": "sd", "MMC": "emmc"}  # device/type of an mmcblk device; any other text is no type (R1)
SECTOR_BYTES = 512
DISK_KEYS = ("name", "model", "size_bytes", "kind", "transport", "rotational")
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
    skipped: list = field(default_factory=list)  # (line number, reason) - never a value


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


def _addrs(n: int, value: object) -> list:
    """P2-D7 R5: every address of the interface (identity proof only, never a fact)."""
    if value is None:
        return []
    bad = SurveyError(f"line {n}: addrs must be a list of at most {MAX_ADDRS} addresses")
    if not isinstance(value, list) or len(value) > MAX_ADDRS:
        raise bad
    out = [address(a) for a in value]
    if any(a is None for a in out):
        raise bad
    return out


def _nic(n: int, data: dict, other: dict, addresses: set | None = None) -> dict | None:
    nic = _clean(n, data, NIC_KEYS)
    if "ip" in nic:
        ip = address(nic["ip"])
        if ip is None:
            raise SurveyError(f"line {n}: ip is not an address")
        nic["ip"] = str(ip)
    extra = _addrs(n, data.get("addrs"))
    dropped_mac = False
    if "mac" in nic:
        mac = nic.pop("mac").lower()
        if not LINK_ADDR_RE.fullmatch(mac):
            raise SurveyError(f"line {n}: mac is not 1-20 hex pairs joined by colons")
        zero = set(mac) <= {"0", ":"}
        if mac.count(":") + 1 == MAC_BYTES and not zero and mac != BROADCAST_MAC:
            nic["mac"] = mac
        else:  # P2-D7 B2: all zero = no link address (loopback, tunnels); not 6 bytes = no MAC (IPoIB, ...)
            dropped_mac = not zero and mac.count(":") + 1 != MAC_BYTES  # R13: broadcast = no address
    ifname = nic.get("ifname") or ""
    ip = address(nic.get("ip"))
    virtual = ifname == "lo" or ifname.startswith(VIRTUAL_PREFIXES)
    if addresses is not None and not virtual:  # R5: only a real NIC's addresses prove the identity
        addresses.update(str(a) for a in [ip, *extra] if a is not None and not a.is_loopback)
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


RESURVEY = "survey the host again with the current survey/ scripts"


def _version(n: int, fmt: str) -> None:
    """P2-D7 R1, P2-D8 A11: only FORMAT is read; the value itself is host-controlled and never printed."""
    if fmt == LEGACY_FORMAT:
        raise SurveyError(
            f"line {n}: {LEGACY_FORMAT} is the format of the survey scripts before 0.1.1 (cpu_cores counted "
            f"logical CPUs); {RESURVEY}"
        )
    if fmt == V2_FORMAT:
        raise SurveyError(
            f"line {n}: {V2_FORMAT} is the format of the 0.1.1 survey scripts (no disk lines); {RESURVEY}"
        )
    if fmt != FORMAT:
        raise SurveyError(f"line {n}: unsupported survey format version (this inventory reads {FORMAT})")


def _skip(n: int, reason: str, other: dict, skipped: list) -> None:
    _count_other(other, reason)
    skipped.append((n, reason))


def _count(n: int, counts: dict, kind: str) -> None:
    counts[kind] = counts.get(kind, 0) + 1
    if counts[kind] > MAX_ITEMS:
        raise SurveyError(f"line {n}: more than {MAX_ITEMS} {kind} lines")


def _flag(n: int, key: str, value: object) -> bool | None:
    """lsblk -J: true/false (util-linux >= 2.33) or "0"/"1"; sysfs lines: 0/1."""
    if value is None or isinstance(value, bool):
        return value
    if value in (0, 1, "0", "1") and not isinstance(value, float):
        return value in (1, "1")
    raise SurveyError(f"line {n}: {key} must be a boolean, 0 or 1")


def _size(n: int, key: str, value: object) -> int | None:
    """A non-negative integer (lsblk older than 2.33 prints it as a decimal string); 0 = no size."""
    if isinstance(value, str) and value.isascii() and value.isdigit() and len(value) <= 20:
        value = int(value)
    if value is None:
        return None
    if not isinstance(value, int) or isinstance(value, bool) or value < 0:
        raise SurveyError(f"line {n}: {key} must be a non-negative integer or null")
    return value or None


def _opt_text(n: int, key: str, value: object) -> str | None:
    if value is None:
        return None
    text = _text(n, key, value).strip()
    return text or None


def _disk(n: int, data: dict, other: dict) -> dict | None:
    """P2-D8: one block device -> {name, model, size_bytes, kind, transport, rotational} (null values
    dropped), or None when it is no physical disk (EXCLUDED_DISK_RE, EXCLUDED_TRANSPORTS, an lsblk TYPE
    other than disk, removable without a size). size: lsblk `size` in bytes, sysfs `size_sectors` in 512-byte
    sectors (multiplied here, never in the shell). kind: nvme (name/transport), sd / emmc (mmcblk by
    device/type SD / MMC, else unknown), usb (removable on the usb transport), else hdd / ssd by rotational,
    unknown without it. R1: an mmc_type other than SD / MMC (e.g. the error text an old adbd printed on
    stdout) is no type, counted in OTHER as `invalid-mmc-type`; never printed."""
    name = _opt_text(n, "name", data.get("name"))
    if name is None:
        raise SurveyError(f"line {n}: a disk line needs the device name")
    rotational = _flag(n, "rota", data.get("rota"))
    removable = _flag(n, "rm", data.get("rm"))
    size = _size(n, "size", data.get("size"))
    sectors = _size(n, "size_sectors", data.get("size_sectors"))
    if size is None and sectors is not None:
        size = sectors * SECTOR_BYTES
    dev_type = _opt_text(n, "type", data.get("type"))
    transport = (_opt_text(n, "tran", data.get("tran")) or "").lower() or None
    model = _opt_text(n, "model", data.get("model"))
    mmc_type = _opt_text(n, "mmc_type", data.get("mmc_type"))
    if (
        EXCLUDED_DISK_RE.fullmatch(name)
        or transport in EXCLUDED_TRANSPORTS
        or (dev_type is not None and dev_type != "disk")
        or (removable and size is None)
    ):
        return None
    if mmc_type is not None and mmc_type.upper() not in MMC_KINDS:
        _count_other(other, "invalid-mmc-type")
    if name.startswith("nvme") and transport is None:
        transport = "nvme"
    if name.startswith("mmcblk") and transport is None:
        transport = "mmc"
    if transport == "nvme":
        kind = "nvme"
    elif transport == "mmc":
        kind = MMC_KINDS.get((mmc_type or "").upper(), "unknown")
    elif transport == "usb" and removable:
        kind = "usb"
    elif rotational is None:
        kind = "unknown"
    else:
        kind = "hdd" if rotational else "ssd"
    disk = {
        "name": name,
        "model": model,
        "size_bytes": size,
        "kind": kind,
        "transport": transport,
        "rotational": rotational,
    }
    return {k: v for k, v in disk.items() if v is not None}


def _add_disk(n: int, disk: dict | None, disks: list, other: dict, skipped: list) -> None:
    """None = no physical disk (`excluded-disk`). R1: a disk with neither a size nor a kind tells nothing but
    a device name (a block device whose files could not be read) - skipped as `unreadable-disk`, so it cannot
    close the disk>=1 gap or replace a notes disk."""
    if disk is None:
        _count_other(other, "excluded-disk")
    elif disk.get("size_bytes") is None and disk["kind"] == "unknown":
        _skip(n, "unreadable-disk", other, skipped)
    else:
        disks.append(disk)


def parse(text: str, host: str) -> Survey:  # noqa: C901, PLR0912 - one branch per survey kind
    if len(text.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        raise SurveyError(f"the survey file is larger than {MAX_BYTES} bytes")
    facts: dict = {"hardware": {}, "os": {}, "interfaces": [], "storage": [], "disks": []}
    at, ignored, other, exports, counts = None, 0, {}, {}, {}
    device_hostname, addresses, skipped = None, set(), []
    for n, raw in enumerate(text.splitlines(), 1):
        if not raw.strip():
            continue
        line = _load(n, raw)
        fmt = line.get("format") if isinstance(line, dict) else None
        if not (isinstance(fmt, str) and fmt.startswith(FORMAT_FAMILY)):
            ignored += 1
            continue
        _version(n, fmt)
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
            if data.get("cpu_cores") is not None and "cpu_threads" not in data:
                raise SurveyError(
                    f"line {n}: cpu_cores without cpu_threads (the pre-0.1.1 meaning); {RESURVEY}"
                )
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
                _skip(n, "flagged-storage", other, skipped)  # P2-D7 B3: skipped and counted, never printed
                continue
            vol = _clean(n, data, ("mount", "fs", "size_mb", "size_kb"))
            if "size_mb" in vol:
                vol["size_bytes"] = vol.pop("size_mb") * 1024 * 1024
            if "size_kb" in vol:  # P2-D8: adb-survey.sh (df -k; no shell arithmetic on the device)
                vol["size_bytes"] = vol.pop("size_kb") * 1024
            if vol.get("mount"):
                facts["storage"].append(vol)
        elif kind == "disk":
            _count(n, counts, kind)
            if _flagged(data):
                _skip(n, "flagged-disk", other, skipped)  # like a flagged storage line: never printed
                continue
            _add_disk(n, _disk(n, data, other), facts["disks"], other, skipped)
        elif kind == "lsblk":  # P2-D8: the `lsblk -J -b -d` document of host-survey.sh, one line
            devices, mmc_types = data.get("blockdevices"), data.get("mmc_types") or {}
            if not isinstance(devices, list) or not isinstance(mmc_types, dict):
                raise SurveyError(f"line {n}: an lsblk line needs a blockdevices list (and mmc_types object)")
            for dev in devices:
                _count(n, counts, "disk")
                if not isinstance(dev, dict):
                    raise SurveyError(f"line {n}: a blockdevices entry must be an object")
                if _flagged(dev):
                    _skip(n, "flagged-disk", other, skipped)
                    continue
                mmc_type = mmc_types.get(dev["name"]) if isinstance(dev.get("name"), str) else None
                _add_disk(n, _disk(n, {**dev, "mmc_type": mmc_type}, other), facts["disks"], other, skipped)
        elif kind == "export":
            _count(n, counts, kind)
            if _flagged(data):
                _skip(n, "flagged-export", other, skipped)  # R7: like a flagged storage line
                continue
            exp = _clean(n, data, ("path", "rule"))
            if "path" in exp and "rule" in exp:
                exports[exp["path"]] = exp["rule"]
        else:
            other[kind] = other.get(kind, 0) + 1
    if at is None:
        raise SurveyError(f"no {FORMAT} line")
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
        skipped=skipped,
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


def identity_notice(host: dict, parsed: Survey) -> str | None:
    """P2-D7 R5: the identity rests on the primary IP alone when the host has no stored device_hostname; the
    surveyed one (validated single-line text, JSON-quoted) is offered to store as the second proof."""
    if host.get("device_hostname"):
        return None
    seen = json.dumps(parsed.device_hostname, ensure_ascii=True) if parsed.device_hostname else None
    offer = (
        f"surveyed device_hostname {seen}: store it on the host to make it a second proof"
        if seen
        else "the survey reports no device_hostname"
    )
    return f"identity rests on the primary IP only (the host has no stored device_hostname); {offer}"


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
    disks = _plan_disks(host.get("disks") or [], facts.get("disks") or [], source, prefer, changes, conflicts)
    if disks is not None:
        body["disks"] = disks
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


def _plain(disk: dict) -> dict:
    return {k: disk[k] for k in DISK_KEYS if disk.get(k) is not None}


def _source_kinds(disk: dict) -> set:
    return {src.get("kind") for src in (disk.get("sources") or {}).values() if isinstance(src, dict)}


def _pair(stored: list[dict], measured: list[dict]) -> list[tuple[dict, int]]:
    """A9: each notes disk -> the closest measured disk (same transport first when the notes give one, then
    the nearest size), each measured disk used once."""
    free = list(range(len(measured)))
    pairs = []
    for old in stored:
        if not free:
            break
        same = [i for i in free if old.get("transport") and measured[i].get("transport") == old["transport"]]
        pool = same or free

        def distance(i: int, old: dict = old) -> float:
            a, b = old.get("size_bytes"), measured[i].get("size_bytes")
            return abs(a - b) if a is not None and b is not None else float("inf")

        best = min(pool, key=distance)
        free.remove(best)
        pairs.append((old, best))
    return pairs


def _plan_disks(stored, measured, source, prefer, changes, conflicts) -> list | None:  # noqa: PLR0913
    """P2-D8: the disk list is written as ONE replace (PUT .../facts `disks`); None = no change.
    - no surveyed disk: nothing (a survey that could not read the block devices removes nothing);
    - no stored disk: every surveyed disk is set;
    - every stored disk has notes sources only (A9): the notes list is REPLACED by the measured disks (the
      replacement is one change, shown in the dry-run) when every notes disk is paired with a measured
      disk that has a size (R2: a weaker measurement - fewer disks, e.g. one skipped as flagged-disk, or a
      disk without a size - never replaces notes); else the whole list is ONE conflict (`disks`) and the
      notes stay, unless prefer. A notes kind that differs from the measured kind of its paired disk is a
      conflict and the notes kind (with its source) stays, unless prefer;
    - else the disks are matched by device name: a new device is added, a different value is a conflict
      unless prefer, a stored disk the survey did not report is kept."""
    if not measured:
        return None
    fresh = [{**d, "sources": dict.fromkeys(d, source)} for d in measured]
    if not stored:
        changes.extend((f"disks[{d['name']}]", None, d) for d in measured)
        return fresh
    if all(_source_kinds(d) <= {"notes"} for d in stored):
        pairs = _pair(stored, measured)
        sized = len(pairs) == len(stored) and all(fresh[i].get("size_bytes") is not None for _old, i in pairs)
        if not sized and not prefer:
            kind = "notes" if any(_source_kinds(d) for d in stored) else None
            conflicts.append(("disks", [_plain(d) for d in stored], kind, [_plain(d) for d in fresh]))
            return None
        for old, i in pairs:
            row, notes_kind = fresh[i], old.get("kind")
            if notes_kind is None or row.get("kind") in (None, notes_kind):
                continue
            path = f"disks[{row['name']}].kind"
            if prefer:
                changes.append((path, notes_kind, row["kind"]))
                continue
            conflicts.append((path, notes_kind, _kind(old.get("sources"), "kind"), row["kind"]))
            row["kind"] = notes_kind
            if (old.get("sources") or {}).get("kind") is not None:
                row["sources"]["kind"] = old["sources"]["kind"]
        changes.append(("disks", [_plain(d) for d in stored], [_plain(d) for d in fresh]))
        return fresh
    rows = [{k: v for k, v in d.items() if k not in ("ord", "attributes")} for d in stored]
    changed = False
    for new in measured:
        cur = next((r for r in rows if r.get("name") == new["name"]), None)
        if cur is None:
            rows.append({**new, "sources": dict.fromkeys(new, source)})
            changes.append((f"disks[{new['name']}]", None, new))
            changed = True
            continue
        for col, value in new.items():
            if col == "name":
                continue
            path = f"disks[{new['name']}].{col}"
            if _compare(
                path, cur.get(col), _kind(cur.get("sources"), col), value, prefer, changes, conflicts
            ):
                cur[col] = value
                cur.setdefault("sources", {})[col] = source
                changed = True
    return rows if changed else None
