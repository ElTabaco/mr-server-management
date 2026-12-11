"""RAM and Disk cell text (P2-D8, A4/A5). Stdlib only.

One formatter for the Server-Groups RAM/Disk columns (generators/server_groups.py), `inventory list hosts`
(commands/read.py) and - as a parity-tested SQL copy - the ram/disks columns of reporting.hardware
(migrations/0006_disks_sizes.sql; tests/test_gaps_parity.py).

format_ram(memory_mb) -> None (unknown) | '457 MiB' (below 1024 MiB) | '14.4 GiB' (binary units, one decimal).
    memory_mb is the measured MemTotal (usable RAM), not the nominal size: a 2 GB board shows '1.8 GiB'.
format_size(size_bytes) -> decimal units like the disk label: whole GB below 1000 GB ('512 GB'), else TB with
    at most one decimal ('4 TB', '1.5 TB'); below 1 GB whole MB ('256 MB').
format_disks(disks) -> None (no disk rows) | the disks grouped by their size text, largest first, a count
    prefix for a group of two or more, joined by ' + ' ('2x 4 TB + 500 GB'); a disk without a size is '?'
    and comes last ('512 GB + ?').
Rounding is half up on the exact integer value (integer arithmetic, no float), so SQL and Python agree.
"""

from __future__ import annotations

__all__ = ["format_disks", "format_ram", "format_size"]

MIB_PER_GIB = 1024
GB = 1_000_000_000
MB = 1_000_000
TENTH_TB = 100_000_000_000
UNKNOWN_SIZE = "?"


def _positive(value: object, what: str) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value <= 0:
        raise ValueError(f"{what} must be a positive integer")
    return value


def format_ram(memory_mb: int | None) -> str | None:
    if memory_mb is None:
        return None
    mb = _positive(memory_mb, "memory_mb")
    if mb < MIB_PER_GIB:
        return f"{mb} MiB"
    tenths = (mb * 10 + MIB_PER_GIB // 2) // MIB_PER_GIB
    return f"{tenths // 10}.{tenths % 10} GiB"


def format_size(size_bytes: int) -> str:
    size = _positive(size_bytes, "size_bytes")
    if size < GB:
        return f"{(size + MB // 2) // MB} MB"
    gb = (size + GB // 2) // GB
    if gb < 1000:
        return f"{gb} GB"
    tenths = (size + TENTH_TB // 2) // TENTH_TB
    return f"{tenths // 10} TB" if tenths % 10 == 0 else f"{tenths // 10}.{tenths % 10} TB"


def format_disks(disks: list[dict] | None) -> str | None:
    if not disks:
        return None
    groups: dict[str, list] = {}  # label -> [count, largest size or -1]
    for disk in disks:
        size = (disk or {}).get("size_bytes")
        label = UNKNOWN_SIZE if size is None else format_size(size)
        entry = groups.setdefault(label, [0, -1])
        entry[0] += 1
        entry[1] = max(entry[1], -1 if size is None else size)
    order = sorted(groups.items(), key=lambda kv: (-kv[1][1], kv[0]))
    return " + ".join(label if n == 1 else f"{n}x {label}" for label, (n, _size) in order)
