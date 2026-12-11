"""Server-Groups.md generator: per-group vault blocks (plan 1.8, A1, e2, c2-a7, c2-p2; T29B). Stdlib only.

The DB is the master of every group's host table; everything else in the vault file stays hand-written.
Each group's table is ONE generated block, in the marker form of the T58B fixture and the T22 parser
(B5-n1; the `msm:generated:start/end` wording of plan 1.8 is superseded):

    <!-- msm:begin group=<g> sha256=<sha256 of the body lines, each + "\\n"> -->
    | Host | IP | User | ... |          vault.columns (default DEFAULT_COLUMNS)
    |---|---|---|...|
    | <host> | <ip> | <user> | ... |    hosts with an artifacts.server_groups entry, by (sort_order, name)
    <!-- msm:end group=<g> -->

Cells: Host = host name, IP = primary interface IP, User = the ssh option User, RAM = hardware.memory_mb and
Disk = the host's disks (P2-D8, msm_inventory.sizes: '14.4 GiB', '2x 4 TB + 500 GB'; derived, never from the
stored cells; shown only where the group's vault columns name them), other columns = vault_row.cells; a
missing value renders as "-". IP and User carry their vault note (P2-D5, msm_inventory.
vault_notes): vault_row.cells['IP' / 'User'] holds the verbatim text after the value, rendered as
'<value> <note>' ('- <note>' without a value). Every cell is check_markdown_cell'ed (single line, no
`<!--` / `-->`) and escaped (backslash doubled, `|` -> `\\|`).

render_server_groups(snapshot, text, overwrite=False) -> Rendered(text, appended, removed, unmanaged):
- a group section (`## <vault heading>`, or the block of the group) gets its block in place of its legacy
  table or old block; lines outside the replaced ranges stay byte-identical;
- an old block whose body no longer matches its marker hash is a hand edit -> HandEditError (unless
  overwrite);
- a legacy table (no markers) of a known group whose columns or rows differ from the database rows ->
  LegacyTableDiffers, a HandEditError (unless overwrite; B12-F4): the conversion never drops vault text
  silently, and a block whose two marker lines were removed is checked the same way;
- an IP/User note that is blank or ends in whitespace (the parser strips the cell, so it cannot round-trip) ->
  RenderError `group <g>: a vault <col> note must not be blank or end in whitespace`, overwrite or not;
- a DB group without a section -> a new section (heading, blank, intro, blank, block, blank) after the last
  group section (`appended`); a block of a group the DB no longer has is removed (`removed`; heading and
  prose stay); a legacy table of an unknown group is left alone (`unmanaged`);
- validated first (group name rule, heading `## <cell text>`, intro lines plain text, columns with `Host`
  first), then re-parsed with parsers/server_groups: every block ok and its rows equal to the DB rows;
  title, intro and other sections unchanged. Any refusal -> RenderError (no value in the message).
convert_legacy(text): each legacy table becomes a block in place (canonical table from the parsed cells,
group = the heading text, which must follow the group name rule); every row must re-parse with equal cells.
write_server_groups(target, snapshot, state_dir=..., live=False, overwrite=False) -> (status, Rendered).
"""

from __future__ import annotations

import os
from dataclasses import dataclass, field

from msm_inventory import atomic, sizes, vault_notes
from msm_inventory import validate as v
from msm_inventory.generators import RenderError
from msm_inventory.parsers import server_groups as parser
from msm_inventory.parsers.errors import ParseError

__all__ = ["DEFAULT_COLUMNS", "HandEditError", "LegacyTableDiffers", "Rendered", "convert_legacy"]
__all__ += ["render_server_groups", "write_server_groups"]

DEFAULT_COLUMNS = ["Host", "IP", "User", "Access", "Role/Status"]
# P2-D8 (A3): reserved derived columns - rendered from the database only when a group's vault columns name
# them (owner: after `User`), never read from vault_row.cells; not in DEFAULT_COLUMNS, so the 0.1.x output
# stays unchanged.
SIZE_COLUMNS = ("RAM", "Disk")
MISSING = "-"
_BAD_INTRO_START = ("|", "#", " ", "\t")


class HandEditError(RenderError):
    """A generated block was edited by hand (body hash != marker hash); names the group only."""


class LegacyTableDiffers(HandEditError):
    """B12-F4: a legacy table (no markers) of a known group differs from the database rows - group only."""


@dataclass
class Rendered:
    text: str
    appended: list[str] = field(default_factory=list)
    removed: list[str] = field(default_factory=list)
    unmanaged: list[str] = field(default_factory=list)


# ------------------------------------------------------------------------------------------- validation


def _cell(where: str, value: object) -> str:
    try:
        return v.escape_markdown_cell(value)
    except v.ValidationError as exc:
        raise RenderError(f"{where}: {exc.reason}") from None


def _layout(group: dict) -> tuple[str, list[str], list[str]]:
    name = group.get("name")
    try:
        v.check_group_name(name)
    except v.ValidationError as exc:
        raise RenderError(f"group name: {exc.reason}") from None
    vault = group.get("vault") or {}
    heading = vault.get("heading") or f"## {name}"
    title = heading[3:] if heading.startswith("## ") else ""
    _cell(f"group {name} heading", title)
    if not title.strip() or title != title.strip():
        raise RenderError(f"group {name}: the vault heading must be '## <text>'")
    intro = list(vault.get("intro") or [])
    for line in intro:
        _cell(f"group {name} intro", line)
        if line.startswith(_BAD_INTRO_START) or not line.strip():
            raise RenderError(f"group {name}: an intro line must be plain text")
    columns = list(vault.get("columns") or DEFAULT_COLUMNS)
    for col in columns:
        _cell(f"group {name} column", col)
    if (
        columns[0] != "Host"
        or len(set(columns)) != len(columns)
        or not all(c.strip() == c and c for c in columns)
    ):
        raise RenderError(f"group {name}: columns must be distinct, non-blank and start with 'Host'")
    return heading, intro, columns


def _ip(host: dict) -> str | None:
    with_ip = [n for n in host.get("interfaces") or [] if n.get("ip")]
    primary = [n for n in with_ip if n.get("is_primary")]
    return (primary or with_ip)[0]["ip"] if with_ip else None


def _sizes(name: str, host: dict, columns: list[str]) -> dict:
    """The SIZE_COLUMNS this group's columns name (R4: formatted only then, so a value the DB CHECKs would
    refuse - from a cache or a hand-made document - stops only a group that shows it, as a RenderError naming
    the group and the column, never the value)."""
    values = {"RAM": (sizes.format_ram, (host.get("hardware") or {}).get("memory_mb"))}
    values["Disk"] = (sizes.format_disks, host.get("disks"))
    out = {}
    for col in SIZE_COLUMNS:
        if col in columns:
            fmt, value = values[col]
            try:
                out[col] = fmt(value)
            except ValueError:
                raise RenderError(f"group {name}: {col} needs positive integer sizes") from None
    return out


def _rows(snapshot: dict, name: str, columns: list[str]) -> list[dict]:
    members = [
        h
        for h in snapshot.get("hosts") or []
        if h.get("group") == name and (h.get("artifacts") or {}).get("server_groups") is not None
    ]
    members.sort(key=lambda h: (h["artifacts"]["server_groups"].get("sort_order") or 0, h["name"]))
    rows = []
    for h in members:
        cells = dict((h.get("vault_row") or {}).get("cells") or {})
        values = {
            "IP": _ip(h),
            "User": next((val for key, val in h.get("ssh_options") or [] if key == "User"), None),
        }
        for col in vault_notes.NOTE_COLUMNS:
            note = cells.get(col)
            if isinstance(note, str) and (not note.strip() or note != note.rstrip()):
                # P2-D5 R1: the parser strips the cell, so such a note cannot survive the round trip
                raise RenderError(f"group {name}: a vault {col} note must not be blank or end in whitespace")
        cells |= {col: vault_notes.join_cell(values[col], cells.get(col)) for col in vault_notes.NOTE_COLUMNS}
        cells["Host"] = h["name"]
        cells |= _sizes(name, h, columns)
        rows.append({c: MISSING if cells.get(c) in (None, "") else cells[c] for c in columns})
    return rows


def _table(where: str, columns: list[str], rows: list[dict]) -> list[str]:
    lines = ["| " + " | ".join(_cell(where, c) for c in columns) + " |", "|" + "---|" * len(columns)]
    for row in rows:
        lines.append("| " + " | ".join(_cell(where, row[c]) for c in columns) + " |")
    return lines


def _block(name: str, table: list[str]) -> list[str]:
    return [
        f"<!-- msm:begin group={name} sha256={parser.body_sha256(table)} -->",
        *table,
        f"<!-- msm:end group={name} -->",
    ]


# ------------------------------------------------------------------------------------------- render


def _parse(text: str, what: str) -> parser.ServerGroups:
    try:
        return parser.parse(text)
    except ParseError as exc:
        raise RenderError(f"{what} (line {exc.line_no})") from None


def _section_range(section: parser.GroupSection) -> tuple[int, int]:
    """0-based [start, stop) of the section's block or legacy table."""
    if section.block is not None:
        return section.block.begin_line - 1, section.block.end_line
    return section.table_start - 1, section.table_end


def _join(lines: list[str], newline_at_end: bool) -> str:
    return "\n".join(lines) + ("\n" if newline_at_end else "")


def render_server_groups(snapshot: dict, text: str, *, overwrite: bool = False) -> Rendered:
    groups = sorted(
        snapshot.get("groups") or [], key=lambda g: (g.get("sort_order") or 0, str(g.get("name")))
    )
    want = {}
    for g in groups:
        heading, intro, columns = _layout(g)
        rows = _rows(snapshot, g["name"], columns)
        want[g["name"]] = (
            heading,
            intro,
            columns,
            rows,
            _block(g["name"], _table(f"group {g['name']}", columns, rows)),
        )
    by_heading = {w[0]: name for name, w in want.items()}
    if len(by_heading) != len(want):
        raise RenderError("two groups share one vault heading")
    old = _parse(text, "the current file does not parse")
    lines = text.split("\n")
    newline_at_end = bool(lines) and lines[-1] == ""
    if newline_at_end:
        lines = lines[:-1]
    result = Rendered(text="")
    edits: list[tuple[int, int, list[str]]] = []
    placed: set[str] = set()
    emptied: list[str] = []  # headings of sections whose block was removed: prose only from now on
    for section in old.groups:
        if section.block is not None:
            name = section.block.group
            if not section.block.ok and not overwrite:
                raise HandEditError(f"hand-edited generated block of group {name}")
        else:
            name = by_heading.get(section.heading)
            if name in want and not overwrite and _legacy_differs(section, want[name]):
                raise LegacyTableDiffers(f"legacy table of group {name} differs from the database rows")
        start, stop = _section_range(section)
        if name in want:
            if name in placed:
                raise RenderError(f"group {name} has two sections")
            placed.add(name)
            edits.append((start, stop, want[name][4]))
        elif section.block is not None:
            if (
                start > 0
                and stop < len(lines)
                and lines[start - 1].strip() == ""
                and lines[stop].strip() == ""
            ):
                stop += 1  # drop one of the two blank lines around the removed block
            edits.append((start, stop, []))
            result.removed.append(name)
            emptied.append(section.heading)
        else:
            result.unmanaged.append(section.heading[3:].strip())
    for start, stop, new in sorted(edits, reverse=True):
        lines[start:stop] = new
    new_groups = [name for name in want if name not in placed]
    if new_groups:
        # after the last group section = before the next '## ' heading behind it (or at the end)
        last = max((s.heading_line for s in old.groups), default=0)
        shift = sum(len(new) - (stop - start) for start, stop, new in edits if start < last)
        last_idx = last - 1 + shift if last else -1
        insert = next((i for i in range(last_idx + 1, len(lines)) if lines[i].startswith("## ")), len(lines))
        chunk: list[str] = []
        for name in new_groups:
            heading, intro, _columns, _rows_, block = want[name]
            chunk += [heading, "", *intro, *([""] if intro else []), *block, ""]
            result.appended.append(name)
        if insert == len(lines):
            if lines and lines[-1].strip() != "":
                chunk = ["", *chunk]
            chunk = chunk[:-1]
        lines[insert:insert] = chunk
    result.text = _join(lines, newline_at_end or not lines)
    _verify(old, _parse(result.text, "output does not re-parse"), want, result, emptied)
    return result


def _legacy_differs(section: parser.GroupSection, want: tuple) -> bool:
    """B12-F4: a legacy table is replaced only when it holds exactly the database rows (columns + cells)."""
    _heading, _intro, columns, rows, _block_lines = want
    return section.columns != columns or [r.cells for r in section.rows] != rows


def _verify(
    old: parser.ServerGroups, new: parser.ServerGroups, want: dict, result: Rendered, emptied: list[str]
) -> None:
    sections = {s.block.group: s for s in new.groups if s.block is not None}
    for name, (heading, _intro, columns, rows, _lines) in want.items():
        s = sections.get(name)
        if (
            s is None
            or not s.block.ok
            or s.columns != columns
            or [r.cells for r in s.rows] != rows
            or (name in result.appended and s.heading != heading)
        ):
            raise RenderError(f"output re-parses to a different table for group {name}")
    if set(sections) - set(want) or any(name in sections for name in result.removed):
        raise RenderError("output re-parses with a block the database does not have")
    other = [(s.heading, s.lines) for s in old.other_sections]
    now = [(s.heading, s.lines) for s in new.other_sections if s.heading not in emptied]
    if (new.title, new.intro, now) != (
        old.title,
        old.intro,
        other,
    ):
        raise RenderError("output re-parses with changed text outside the group blocks")


# ------------------------------------------------------------------------------------------- legacy


def convert_legacy(text: str) -> str:
    old = _parse(text, "the file does not parse")
    lines = text.split("\n")
    edits = []
    for section in old.groups:
        if section.block is not None:
            continue
        name = section.heading[3:].strip()
        try:
            v.check_group_name(name)
        except v.ValidationError as exc:
            raise RenderError(f"legacy section heading as group name: {exc.reason}") from None
        rows = [r.cells for r in section.rows]
        start, stop = _section_range(section)
        edits.append((start, stop, _block(name, _table(f"group {name}", section.columns, rows))))
    for start, stop, new in sorted(edits, reverse=True):
        lines[start:stop] = new
    out = "\n".join(lines)
    new = _parse(out, "converted file does not re-parse")
    before = [(s.heading, s.columns, [r.cells for r in s.rows]) for s in old.groups]
    after = [(s.heading, s.columns, [r.cells for r in s.rows]) for s in new.groups]
    if before != after or not all(s.block is not None for s in new.groups):
        raise RenderError("converted tables are not equivalent to the legacy tables")
    if (new.title, new.intro, [(s.heading, s.lines) for s in new.other_sections]) != (
        old.title,
        old.intro,
        [(s.heading, s.lines) for s in old.other_sections],
    ):
        raise RenderError("conversion changed text outside the group tables")
    return out


def write_server_groups(
    target: str | os.PathLike,
    snapshot: dict,
    *,
    state_dir: str | os.PathLike | None,
    live: bool = False,
    overwrite: bool = False,
) -> tuple[str, Rendered]:
    """Render into the current file (it holds the hand-written prose, so it must exist), then atomic write."""
    if not os.path.isfile(target):
        raise RenderError("Server-Groups.md must exist: its hand-written prose is the template")
    with open(target, encoding="utf-8") as fh:
        text = fh.read()
    result = render_server_groups(snapshot, text, overwrite=overwrite)
    return atomic.write(target, result.text, state_dir=state_dir, artifact="server_groups", live=live), result
