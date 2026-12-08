"""Server-Groups.md parser: legacy group tables + per-group generated blocks (plan 1.8, A1, c2-a7, c2-p2).

Document: `# <title>`, intro lines, then `## <heading>` sections. A GROUP section holds exactly one host table
(header row starting with `Host`, a `|---|` separator row, one row per host) - either bare (legacy form) or as
the body of ONE generated block (the T58B fixture's markers are the contract):

    <!-- msm:begin group=<g> sha256=<sha256 of the body> -->
    | Host | IP | ... |
    |---|---|...|
    | ... |
    <!-- msm:end group=<g> -->

Any other `##` section is kept as an "other section" (skipped). `### <host>` and `### <host> (<free text>)`
headings in a group section are host anchors (-> doc_links); other `###` headings are prose.
Rows -> cells (column name -> unescaped text: `\\|` -> `|`, `\\\\` -> `\\`).
Each block reports its marker hash, the actual hash of its body and ok/mismatch; a mismatch is REPORTED, not
raised (the generator decides, c2-p2). Fail closed with ParseError(line_no, rule), never a value: a marker
line that is not exactly one of the two forms, begin without end, end without begin, nested begin, an end
naming another group, a duplicate group block, a block outside a `##` section or two in one section, a bare
table next to a block, a block body that is not exactly a table, bad table structure (no separator row,
wrong cell count, text glued to a table), a Host cell that is not a host name, a host in two rows.
"""

from __future__ import annotations

import hashlib
import re
from dataclasses import dataclass, field

from msm_inventory import validate
from msm_inventory.parsers.errors import ParseError

__all__ = [
    "BEGIN_RE",
    "END_RE",
    "Anchor",
    "Block",
    "GroupSection",
    "OtherSection",
    "Row",
    "ServerGroups",
    "body_sha256",
    "doc_links",
    "parse",
]

BEGIN_RE = re.compile(r"<!-- msm:begin group=([a-z0-9][a-z0-9._-]{0,62}) sha256=([0-9a-f]{64}) -->")
END_RE = re.compile(r"<!-- msm:end group=([a-z0-9][a-z0-9._-]{0,62}) -->")
_MARKER_PREFIX = "<!-- msm:"
_SEPARATOR_CELL = re.compile(r":?-{3,}:?")


@dataclass
class Row:
    cells: dict
    line_no: int

    @property
    def host(self) -> str:
        return self.cells[next(iter(self.cells))]


@dataclass
class Block:
    group: str
    sha256: str
    actual_sha256: str
    begin_line: int
    end_line: int

    @property
    def ok(self) -> bool:
        return self.sha256 == self.actual_sha256


@dataclass
class GroupSection:
    heading: str
    heading_line: int
    intro: list[str] = field(default_factory=list)
    columns: list[str] = field(default_factory=list)
    rows: list[Row] = field(default_factory=list)
    block: Block | None = None
    table_start: int = 0  # first table line (1-based)
    table_end: int = 0  # last table line


@dataclass
class OtherSection:
    heading: str
    heading_line: int
    lines: list[str] = field(default_factory=list)


@dataclass
class Anchor:
    host: str
    heading: str
    line_no: int


@dataclass
class ServerGroups:
    title: str = ""
    intro: list[str] = field(default_factory=list)
    groups: list[GroupSection] = field(default_factory=list)
    other_sections: list[OtherSection] = field(default_factory=list)
    anchors: list[Anchor] = field(default_factory=list)


def body_sha256(body_lines: list[str]) -> str:
    return hashlib.sha256("".join(line + "\n" for line in body_lines).encode("utf-8")).hexdigest()


def _trim(lines: list[str]) -> list[str]:
    start, end = 0, len(lines)
    while start < end and lines[start].strip() == "":
        start += 1
    while end > start and lines[end - 1].strip() == "":
        end -= 1
    return lines[start:end]


def _cells(line: str, line_no: int) -> list[str]:
    if not (line.startswith("|") and line.endswith("|") and len(line) >= 2):
        raise ParseError(line_no, "table row must start and end with '|'")
    cells: list[str] = []
    buf: list[str] = []
    i, inner = 0, line[1:]
    while i < len(inner):
        ch = inner[i]
        if ch == "\\" and i + 1 < len(inner) and inner[i + 1] in "\\|":
            buf.append(inner[i + 1])
            i += 2
            continue
        if ch == "|":
            cells.append("".join(buf).strip())
            buf = []
        else:
            buf.append(ch)
        i += 1
    if "".join(buf).strip():
        raise ParseError(line_no, "table row must end with an unescaped '|'")
    return cells


def _is_host_header(line: str, line_no: int) -> bool:
    """B4B5:r5 - a table whose first header cell is 'Host' after stripping the padding is a host table."""
    try:
        cells = _cells(line, line_no)
    except ParseError:
        return False
    return bool(cells) and cells[0] == "Host"


def _table(lines: list[str], first_no: int, section: GroupSection) -> None:
    if len(lines) < 2:
        raise ParseError(first_no, "a host table needs a header row and a separator row")
    columns = _cells(lines[0], first_no)
    if not columns or columns[0] != "Host":
        raise ParseError(first_no, "a host table's first column must be 'Host'")
    seps = _cells(lines[1], first_no + 1)
    if len(seps) != len(columns) or not all(_SEPARATOR_CELL.fullmatch(c) for c in seps):
        raise ParseError(first_no + 1, "the second table line must be the '|---|' separator row")
    try:
        for col in columns:
            validate.check_markdown_cell(col)
    except validate.ValidationError as exc:
        raise ParseError(first_no, f"column name: {exc.reason}") from None
    section.columns = columns
    for offset, line in enumerate(lines[2:], 2):
        no = first_no + offset
        cells = _cells(line, no)
        if len(cells) != len(columns):
            raise ParseError(no, "table row has a different number of cells than the header")
        try:
            validate.check_host_name(cells[0])
            for cell in cells:
                validate.check_markdown_cell(cell)
        except validate.ValidationError as exc:
            raise ParseError(no, f"{exc.kind}: {exc.reason}") from None
        section.rows.append(Row(dict(zip(columns, cells, strict=True)), no))
    section.table_start, section.table_end = first_no, first_no + len(lines) - 1


def _check_markers(lines: list[str]) -> None:
    """Generated-block structure: exact marker forms, pairing, nesting, one per group, inside a section."""
    open_block: tuple[str, int] | None = None
    in_section = False
    seen: dict[str, int] = {}
    for no, line in enumerate(lines, 1):
        if line.startswith("## "):
            if open_block:
                raise ParseError(open_block[1], "generated block has no end marker")
            in_section = True
            continue
        if not line.startswith(_MARKER_PREFIX):
            continue
        begin, end = BEGIN_RE.fullmatch(line), END_RE.fullmatch(line)
        if begin:
            if open_block:
                raise ParseError(no, "nested generated-block begin marker")
            if not in_section:
                raise ParseError(no, "generated block outside a '## ' group section")
            if begin.group(1) in seen:
                raise ParseError(no, "duplicate generated block for a group")
            seen[begin.group(1)] = no
            open_block = (begin.group(1), no)
        elif end:
            if not open_block:
                raise ParseError(no, "generated-block end marker without a begin marker")
            if end.group(1) != open_block[0]:
                raise ParseError(no, "end marker names another group than its begin marker")
            open_block = None
        else:
            raise ParseError(no, "malformed msm marker line")
    if open_block:
        raise ParseError(open_block[1], "generated block has no end marker")


def _section(heading_no: int, body: list[str]) -> GroupSection | OtherSection:
    """body = the lines after the heading line up to the next '## ' heading."""
    begin_idx = next((i for i, line in enumerate(body) if BEGIN_RE.fullmatch(line)), None)
    indented = next(
        (i for i, line in enumerate(body) if line[:1].isspace() and line.lstrip().startswith("|")), None
    )
    if indented is not None:  # B4B5:r5 - never skip an indented table silently
        raise ParseError(heading_no + 1 + indented, "a table line must not be indented")
    table_idx = [i for i, line in enumerate(body) if line.startswith("|")]
    if begin_idx is None:
        runs: list[list[int]] = []
        for i in table_idx:
            if runs and runs[-1][-1] == i - 1:
                runs[-1].append(i)
            else:
                runs.append([i])
        host_runs = [r for r in runs if _is_host_header(body[r[0]], heading_no + 1 + r[0])]
        if not host_runs:
            return OtherSection("", heading_no)
        if len(host_runs) > 1:
            raise ParseError(heading_no + 1 + host_runs[1][0], "more than one host table in a group section")
        run = host_runs[0]
        start, stop = run[0], run[-1] + 1
        block = None
    else:
        end_idx = next(i for i in range(begin_idx + 1, len(body)) if END_RE.fullmatch(body[i]))
        begins = [i for i, line in enumerate(body) if BEGIN_RE.fullmatch(line)]
        if len(begins) > 1:
            raise ParseError(heading_no + 1 + begins[1], "more than one generated block in a section")
        outside = [i for i in table_idx if not begin_idx < i < end_idx]
        if outside:
            raise ParseError(heading_no + 1 + outside[0], "a bare table next to a generated block")
        start, stop = begin_idx + 1, end_idx
        inner = body[start:stop]
        if not inner or not all(line.startswith("|") for line in inner):
            raise ParseError(heading_no + 1 + begin_idx, "a generated block must hold exactly one table")
        group, marker_hash = BEGIN_RE.fullmatch(body[begin_idx]).groups()  # type: ignore[union-attr]
        block = Block(
            group, marker_hash, body_sha256(inner), heading_no + 1 + begin_idx, heading_no + 1 + end_idx
        )
    section = GroupSection(heading="", heading_line=heading_no, block=block)
    marker_or_table = begin_idx if begin_idx is not None else start
    section.intro = _trim(body[:marker_or_table])
    _table(body[start:stop], heading_no + 1 + start, section)
    after = stop + 1 if block else stop
    if after < len(body) and body[after].strip() != "":
        raise ParseError(heading_no + 1 + after, "a host table (or block) must be followed by a blank line")
    return section


def parse(text: str) -> ServerGroups:
    lines = text.split("\n")
    if lines and lines[-1] == "":
        lines = lines[:-1]
    _check_markers(lines)
    doc = ServerGroups()
    if not lines or not lines[0].startswith("# "):
        raise ParseError(1, "the document must start with a '# ' title line")
    doc.title = lines[0]
    heads = [i for i, line in enumerate(lines) if line.startswith("## ")]
    first_head = heads[0] if heads else len(lines)
    doc.intro = _trim(lines[1:first_head])
    rows_seen: dict[str, int] = {}
    for n, h in enumerate(heads):
        stop = heads[n + 1] if n + 1 < len(heads) else len(lines)
        body = lines[h + 1 : stop]
        section = _section(h + 1, body)
        section.heading = lines[h]
        if isinstance(section, OtherSection):
            section.lines = _trim(lines[h:stop])
            doc.other_sections.append(section)
            continue
        for row in section.rows:
            if row.host in rows_seen:
                raise ParseError(row.line_no, "a host appears in two table rows")
            rows_seen[row.host] = row.line_no
        doc.groups.append(section)
        hosts = {r.host for r in section.rows}
        for offset, line in enumerate(body, h + 2):
            host = _anchor_host(line, hosts)
            if host is not None:
                doc.anchors.append(Anchor(host, line, offset))
    return doc


def _anchor_host(line: str, hosts: set[str]) -> str | None:
    """The row host of a host heading: `### <host>` or `### <host> (<free text>)` (T23-FFIX-3, the real
    form). Any other level-3 heading (prose, a prefix of a host name, an alias) is not an anchor."""
    if not line.startswith("### "):
        return None
    text = line[4:].strip()
    host, _, rest = text.partition(" ")
    if host not in hosts:
        return None
    return host if rest == "" or (rest.startswith("(") and rest.endswith(")")) else None


def doc_links(doc: ServerGroups, doc_path: str) -> dict[str, list[dict]]:
    """host -> [{kind: 'vault', target: '<doc_path>#<heading text>', title: <heading text>}] per host anchor;
    the heading text is the full heading after '### ' (the host name alone for a bare host heading)."""
    out: dict[str, list[dict]] = {}
    for anchor in doc.anchors:
        text = anchor.heading[4:].strip()
        link = {"kind": "vault", "target": f"{doc_path}#{text}", "title": text}
        out.setdefault(anchor.host, []).append(link)
    return out
