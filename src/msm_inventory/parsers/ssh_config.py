"""SSH config parser (plan 0 fact 3, 1.3, 1.5; T19). Stdlib only.

Layout (blank line = exactly one empty line between blocks; two in a row -> ParseError):

    <header comment lines>                       -> SshConfig.header (may be empty)
    <generators.ssh_guard.SSH_GUARD_DIRECTIVES>  directly after the header, no blank line (B16-D1: the REAL
                                                 form of the live config; missing/altered -> ParseError)
    <blank>
    Host *                                       -> SshConfig.defaults (verbatim lines)
        <Keyword> <value>
    <blank>
    # ===== GROUP: <name> =====                  -> SshGroup
    # <group comment lines>
    [<blank>]                                    -> SshGroup.blank_after_comment (B4B5:r6: both forms exist;
                                                    recorded so a regeneration is byte-identical)
    # <host comment lines>                       comment split rule below
    Host <pattern> [<pattern>...]                -> SshHost(names, comment_before, options)
        <Keyword> <value>                        4 spaces, keyword allowlist + value rule (validate.py)
    <blank> ...

Comment split rule: in a comment run directly above a `Host` line, the host's comment starts at the first
line matching `^# (<name>|<alias>)(?!\\w)` (any of the Host patterns; validate.is_ssh_host_comment_start,
also used by the API write and the rename); lines before it belong to the group comment
when the run directly follows the group header, otherwise they cannot be attributed and the file is refused
(they would be lost by a regeneration). Every message names the rule, never the value.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field

from msm_inventory import validate
from msm_inventory.generators.ssh_guard import SSH_GUARD_DIRECTIVES
from msm_inventory.parsers.errors import ParseError

__all__ = ["GROUP_RE", "SshConfig", "SshGroup", "SshHost", "parse"]

GROUP_RE = re.compile(r"# ===== GROUP: ([a-z0-9][a-z0-9._-]{0,62}) =====")
_OPTION_RE = re.compile(r"    ([A-Za-z]+) (\S(?:.*\S)?)")


@dataclass
class SshHost:
    names: list[str]
    comment_before: list[str] = field(default_factory=list)
    options: list[list[str]] = field(default_factory=list)
    line_no: int = 0


@dataclass
class SshGroup:
    name: str
    comment: list[str] = field(default_factory=list)
    hosts: list[SshHost] = field(default_factory=list)
    blank_after_comment: bool = True  # False: the first host block follows the group comment directly
    line_no: int = 0


@dataclass
class SshConfig:
    header: list[str] = field(default_factory=list)
    defaults: list[str] = field(default_factory=list)
    groups: list[SshGroup] = field(default_factory=list)

    @property
    def hosts(self) -> list[SshHost]:
        return [h for g in self.groups for h in g.hosts]


def _comment(line: str, line_no: int) -> str:
    if not line.startswith("#"):
        raise ParseError(line_no, "expected a comment line")
    try:
        validate.check_comment(line)
    except validate.ValidationError as exc:
        raise ParseError(line_no, f"comment: {exc.reason}") from None
    return line


def _option(line: str, line_no: int) -> list[str]:
    m = _OPTION_RE.fullmatch(line)
    if not m:
        raise ParseError(line_no, "option line must be 4 spaces + 'Keyword value'")
    try:
        validate.check_ssh_option(m.group(1), m.group(2))
    except validate.ValidationError as exc:
        raise ParseError(line_no, f"{exc.kind}: {exc.reason}") from None
    return [m.group(1), m.group(2)]


def _patterns(line: str, line_no: int) -> list[str]:
    names = line[len("Host ") :].split(" ")
    try:
        for name in names:
            validate.check_ssh_pattern(name)
    except validate.ValidationError as exc:
        raise ParseError(line_no, f"Host pattern: {exc.reason}") from None
    if len(set(names)) != len(names):
        raise ParseError(line_no, "duplicate Host pattern")
    return names


def _paragraphs(lines: list[str], first_no: int) -> list[list[tuple[int, str]]]:
    """Split numbered lines into blank-separated paragraphs; two blank lines in a row -> ParseError."""
    out: list[list[tuple[int, str]]] = [[]]
    for offset, line in enumerate(lines):
        no = first_no + offset
        if line == "":
            if not out[-1]:
                raise ParseError(no, "more than one blank line between blocks")
            out.append([])
        elif line.strip() == "":
            raise ParseError(no, "whitespace-only line")
        else:
            out[-1].append((no, line))
    if out and not out[-1]:
        out.pop()
    return out


def _host_comment_start(comments: list[tuple[int, str]], names: list[str]) -> int:
    for i, (_, line) in enumerate(comments):
        if validate.is_ssh_host_comment_start(line, names):
            return i
    return len(comments)


def _host_block(par: list[tuple[int, str]], start: int) -> SshHost:
    no, line = par[start]
    if not line.startswith("Host "):
        raise ParseError(no, "expected a 'Host' line")
    host = SshHost(names=_patterns(line, no), line_no=no)
    for opt_no, opt in par[start + 1 :]:
        if opt.startswith("Host ") or opt.startswith("Match ") or opt.startswith("#"):
            raise ParseError(opt_no, "a Host block ends with a blank line")
        host.options.append(_option(opt, opt_no))
    return host


def _group(par_list: list[list[tuple[int, str]]]) -> SshGroup:
    head_no, head = par_list[0][0]
    m = GROUP_RE.fullmatch(head)
    if not m:
        raise ParseError(head_no, "expected '# ===== GROUP: <name> ====='")
    group = SshGroup(name=m.group(1), line_no=head_no)
    for p_index, par in enumerate(par_list):
        body = par[1:] if p_index == 0 else par
        host_at = next((i for i, (_, line) in enumerate(body) if not line.startswith("#")), len(body))
        comments = [(no, _comment(line, no)) for no, line in body[:host_at]]
        if host_at == len(body):  # comments only
            if p_index != 0:
                raise ParseError(comments[0][0], "comment block outside a group header or Host entry")
            group.comment = [c for _, c in comments]
            continue
        host_no, host_line = body[host_at]
        if host_line.startswith(("Match ", "Host *")) or not host_line.startswith("Host "):
            raise ParseError(host_no, "expected a 'Host <patterns>' line inside a group")
        names = _patterns(host_line, host_no)
        split = _host_comment_start(comments, names)
        if split > 0:
            if p_index != 0:
                raise ParseError(comments[0][0], "comment line not attributable to the group or the host")
            group.comment = [c for _, c in comments[:split]]
        if p_index == 0:
            group.blank_after_comment = False
        host = _host_block(body, host_at)
        host.comment_before = [c for _, c in comments[split:]]
        group.hosts.append(host)
    return group


def parse(text: str) -> SshConfig:
    if not text.endswith("\n"):
        raise ParseError(max(1, text.count("\n") + 1), "file must end with a newline")
    if text.endswith("\n\n"):
        raise ParseError(text.count("\n"), "blank line at the end of the file")
    lines = text[:-1].split("\n")
    pars = _paragraphs(lines, 1)
    if not pars:
        raise ParseError(1, "empty SSH config")
    cfg = SshConfig()
    # header + guard: ONE paragraph - comment lines, then exactly the guard directives (B16-D1)
    first = pars[0]
    at = next((i for i, (_, line) in enumerate(first) if not line.startswith("#")), len(first))
    if at == len(first) or not first[at][1].startswith("Match "):
        no = first[at][0] if at < len(first) else (pars[1][0][0] if len(pars) > 1 else len(lines))
        raise ParseError(no, "server-lock guard block missing (must directly follow the header)")
    cfg.header = [_comment(line, no) for no, line in first[:at]]
    guard = first[at:]
    for i, expected in enumerate(SSH_GUARD_DIRECTIVES):
        if i >= len(guard) or guard[i][1] != expected:
            no = guard[i][0] if i < len(guard) else guard[-1][0] + 1
            raise ParseError(no, "server-lock guard block altered")
    if len(guard) != len(SSH_GUARD_DIRECTIVES):
        raise ParseError(guard[len(SSH_GUARD_DIRECTIVES)][0], "server-lock guard block altered (extra line)")
    idx = 1
    # defaults
    if idx >= len(pars) or pars[idx][0][1] != "Host *":
        no = pars[idx][0][0] if idx < len(pars) else len(lines)
        raise ParseError(no, "expected the 'Host *' defaults block after the guard (Host outside a group)")
    defaults = pars[idx]
    for no, line in defaults[1:]:
        _option(line, no)
    cfg.defaults = [line for _, line in defaults]
    idx += 1
    # groups: a group = its header paragraph + following paragraphs until the next header
    seen: set[str] = set()
    current: list[list[tuple[int, str]]] = []
    for par in pars[idx:]:
        if GROUP_RE.fullmatch(par[0][1]):
            if current:
                cfg.groups.append(_group(current))
            current = [par]
        elif not current:
            raise ParseError(par[0][0], "Host or comment outside a group")
        else:
            current.append(par)
    if current:
        cfg.groups.append(_group(current))
    for g in cfg.groups:
        if g.name in seen:
            raise ParseError(g.line_no, "duplicate group block")
        seen.add(g.name)
    names = [n for h in cfg.hosts for n in h.names]
    if len(names) != len(set(names)):
        dup = next(h for h in cfg.hosts if any(names.count(n) > 1 for n in h.names))
        raise ParseError(dup.line_no, "a Host pattern appears in two Host entries")
    return cfg
