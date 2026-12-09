"""SSH config generator (plan 0 fact 3, 1.5, 2.1 T27). Stdlib only.

render_ssh_config(snapshot) -> text, in the layout parsers/ssh_config reads:
    <ssh_config.header slot: comment lines>                (may be empty)
    <generators.ssh_guard.SSH_GUARD_DIRECTIVES>            ALWAYS, the first directive of the file, directly
                                                           after the header (B16-D1: the live config's form)
    blank + <ssh_config.defaults slot: one `Host *` block> (only when the slot has lines)
    per group (sort_order, name): blank, `# ===== GROUP: <name> =====`, group ssh_comment lines, then its
    hosts (artifacts.ssh_config sort_order, name), each: [blank], comment_before lines, `Host <names...>`,
    `    <Keyword> <value>` per ssh_option. The first host follows the group comment directly when
    ssh_blank_after_comment is false. Final newline, no trailing blank line.
Every value is validated first (validate.py: comment lines, group name, Host patterns without `*`, keyword
allowlist + value rule; the slots by check_artifact_text). Invariants on the text: the first directive is the
guard's `Match exec`; ProxyCommand, ProxyJump, Match, Include and the *Command options appear nowhere else;
every other line is a comment, blank, `Host ...` or a 4-space option. Then the text is re-parsed with
parsers/ssh_config and must give the same header, defaults, groups, hosts, comments and options (a file with
neither defaults nor groups is header + guard only and is compared line by line). Any refusal -> RenderError.
write_ssh_config(target, snapshot, state_dir=..., live=False): render, then atomic.write (ssh_config).
"""

from __future__ import annotations

import os

from msm_inventory import atomic
from msm_inventory import validate as v
from msm_inventory.generators import RenderError
from msm_inventory.generators.ssh_guard import SSH_GUARD_DIRECTIVES
from msm_inventory.parsers import ssh_config as parser
from msm_inventory.parsers.errors import ParseError

__all__ = ["render_ssh_config", "write_ssh_config"]

GUARD_ONLY = frozenset({"proxycommand", "proxyjump", "match", "include"})


def _slot(snapshot: dict, slot: str) -> list[str]:
    for t in snapshot.get("artifact_texts") or []:
        if t.get("artifact") == "ssh_config" and t.get("slot") == slot:
            lines = t["body"].split("\n") if t.get("body") else []
            try:
                v.check_artifact_text("ssh_config", slot, lines)
            except v.ValidationError as exc:
                raise RenderError(f"ssh_config.{slot}: {exc.reason}") from None
            return lines
    return []


def _checked(kind: str, check, *args) -> None:
    try:
        check(*args)
    except v.ValidationError as exc:
        raise RenderError(f"{kind}: {exc.reason}") from None


def _model(snapshot: dict) -> list[dict]:
    """[{name, comment, blank, hosts: [{names, comment_before, options}]}] - validated, in render order."""
    groups = sorted(snapshot.get("groups") or [], key=lambda g: (g.get("sort_order", 0), g["name"]))
    by_name: dict[str, dict] = {}
    for g in groups:
        _checked("group name", v.check_group_name, g["name"])
        comment = list(g.get("ssh_comment") or [])
        for line in comment:
            _checked("group comment", v.check_comment, line)
        blank = g.get("ssh_blank_after_comment", True) is not False
        by_name[g["name"]] = {"name": g["name"], "comment": comment, "blank": blank, "hosts": []}
    rows = []
    for h in snapshot.get("hosts") or []:
        entry = (h.get("artifacts") or {}).get("ssh_config")
        if entry is None:
            continue
        if h.get("group") not in by_name:
            raise RenderError("a host with an ssh_config entry is in no known group")
        names = list(entry.get("names") or [])
        if not names:
            raise RenderError("an ssh_config entry needs at least one Host pattern")
        for n in names:
            _checked("Host pattern", v.check_ssh_pattern, n)
        comment = list(entry.get("comment_before") or [])
        for line in comment:
            _checked("host comment", v.check_comment, line)
        options = [list(o) for o in h.get("ssh_options") or []]
        for o in options:
            if len(o) != 2:
                raise RenderError("an ssh option is a [keyword, value] pair")
            _checked("ssh option", v.check_ssh_option, o[0], o[1])
        rows.append((entry.get("sort_order", 0), h["name"], h["group"], names, comment, options))
    for _s, _n, group, names, comment, options in sorted(rows, key=lambda r: (r[0], r[1])):
        by_name[group]["hosts"].append({"names": names, "comment_before": comment, "options": options})
    return list(by_name.values())


def _check_invariants(lines: list[str], guard_at: int) -> None:
    first = next(i for i, line in enumerate(lines) if line and not line.startswith("#"))
    if first != guard_at or lines[first] != SSH_GUARD_DIRECTIVES[0]:
        raise RenderError("the first directive must be the server-lock guard")
    guard = range(guard_at, guard_at + len(SSH_GUARD_DIRECTIVES))
    for i, line in enumerate(lines):
        if i in guard or line == "" or line.startswith("#"):
            continue
        if not (line.startswith("Host ") or (line.startswith("    ") and not line[4:].startswith(" "))):
            raise RenderError("a line is neither a comment, a Host line nor a 4-space option")
        word = line.strip().split(" ", 1)[0].lower()
        if word in GUARD_ONLY or word.endswith("command"):
            raise RenderError("ProxyCommand/Match/Include/*Command outside the guard")


def render_ssh_config(snapshot: dict) -> str:
    header, defaults, groups = _slot(snapshot, "header"), _slot(snapshot, "defaults"), _model(snapshot)
    out = list(header)
    guard_at = len(out)
    out += SSH_GUARD_DIRECTIVES
    if defaults:
        out += ["", *defaults]
    for g in groups:
        out += ["", f"# ===== GROUP: {g['name']} =====", *g["comment"]]
        for i, h in enumerate(g["hosts"]):
            if i > 0 or g["blank"]:
                out.append("")
            out += h["comment_before"]
            out.append("Host " + " ".join(h["names"]))
            out += [f"    {k} {val}" for k, val in h["options"]]
    _check_invariants(out, guard_at)
    text = "\n".join(out) + "\n"
    if not defaults and not groups:
        if text.split("\n")[:-1] != [*header, *SSH_GUARD_DIRECTIVES]:
            raise RenderError("a header + guard file must contain nothing else")
        return text
    try:
        cfg = parser.parse(text)
    except ParseError as exc:
        raise RenderError(f"output does not re-parse (line {exc.line_no})") from None
    got = [
        {
            "name": g.name,
            "comment": g.comment,
            "blank": g.blank_after_comment if g.hosts else True,
            "hosts": [
                {"names": h.names, "comment_before": h.comment_before, "options": h.options} for h in g.hosts
            ],
        }
        for g in cfg.groups
    ]
    want = [g | {"blank": g["blank"] if g["hosts"] else True} for g in groups]
    if cfg.header != header or cfg.defaults != defaults or got != want:
        raise RenderError("output re-parses to a different structure")
    return text


def write_ssh_config(
    target: str | os.PathLike, snapshot: dict, *, state_dir: str | os.PathLike | None, live: bool = False
) -> str:
    """Render (validate, invariants, re-parse) then write atomically. 'written' | 'unchanged'."""
    text = render_ssh_config(snapshot)
    return atomic.write(target, text, state_dir=state_dir, artifact="ssh_config", live=live)
