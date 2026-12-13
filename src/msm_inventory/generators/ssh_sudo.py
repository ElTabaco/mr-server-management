"""ssh-sudo generator (plan 0 fact 4, 1.5, 2.1 T28). Stdlib only.

render_ssh_sudo(template, snapshot) -> text: the HOSTS / PASSWORD_LOGIN region of TEMPLATE (located by
parsers/ssh_sudo) is replaced; everything before and after it stays byte-identical. The region:

    HOSTS = {
        <comment_before lines, 4-space indented>        per host with an ssh_sudo artifact entry
        "<sudo_secret_ref>": ("name", "alias"[, "ip"]),  (entry sort_order, host name)
    }
    <ssh_sudo.password_login_comment slot lines>
    PASSWORD_LOGIN = {"<NAME>", ...}                     entry order; `set()` when empty

Every string is validated first (secret NAME ^[A-Z][A-Z0-9_]{2,63}$, SSH patterns, comment lines, the slot as
comment lines), so it contains no quote, backslash or line break. It is rendered as a double-quoted literal
(the canonical form the T20 parser requires), and ast.literal_eval of that literal must give the value back.
Then the region is checked with ast (parse + literal_eval equal to the input), the whole file must still
parse as Python, and parsers/ssh_sudo must read back the same entries, PASSWORD_LOGIN, comment, prefix and
suffix. Any refusal -> RenderError, nothing written.
write_ssh_sudo(target, snapshot, state_dir=..., live=False, template=None): the current target is the
template unless one is given (a missing target without a template -> RenderError); then atomic.write.
"""

from __future__ import annotations

import ast
import os

from msm_inventory import atomic
from msm_inventory import validate as v
from msm_inventory.generators import RenderError
from msm_inventory.parsers import ssh_sudo as parser
from msm_inventory.parsers.errors import ParseError

__all__ = ["render_ssh_sudo", "write_ssh_sudo"]


def _checked(kind: str, check, value):
    try:
        return check(value)
    except v.ValidationError as exc:
        raise RenderError(f"{kind}: {exc.reason}") from None


def _lit(value: str) -> str:
    """The double-quoted literal of a VALIDATED string; it must evaluate back to the value."""
    text = '"' + value + '"'
    if any(c in value for c in "\"'\\\n\r") or ast.literal_eval(text) != value:
        raise RenderError("a string cannot be rendered as a plain literal")
    return text


def _entries(snapshot: dict) -> list[tuple[str, list[str], list[str], bool]]:
    rows = []
    for h in snapshot.get("hosts") or []:
        entry = (h.get("artifacts") or {}).get("ssh_sudo")
        if entry is None:
            continue
        ref = next((a for a in h.get("access") or [] if a.get("sudo_secret_ref")), None)
        if ref is None:
            raise RenderError("an ssh_sudo entry needs a sudo secret NAME on the host's access")
        secret = _checked("secret NAME", v.check_secret_name, ref["sudo_secret_ref"])
        names = list(entry.get("names") or [])
        if not 2 <= len(names) <= 3:
            raise RenderError("an ssh_sudo entry has 2 or 3 names")
        for n in names:
            _checked("ssh_sudo name", v.check_ssh_pattern, n)
        comment = [
            _checked("ssh_sudo comment", v.check_ssh_sudo_comment, c)
            for c in entry.get("comment_before") or []
        ]
        rows.append(
            (entry.get("sort_order", 0), h["name"], secret, names, comment, bool(ref.get("password_login")))
        )
    rows.sort(key=lambda r: (r[0], r[1]))
    out = [(secret, names, comment, login) for _s, _n, secret, names, comment, login in rows]
    if len({r[0] for r in out}) != len(out):
        raise RenderError("a secret NAME is used by two ssh_sudo entries")
    return out


def _slot(snapshot: dict) -> list[str]:
    for t in snapshot.get("artifact_texts") or []:
        if t.get("artifact") == "ssh_sudo" and t.get("slot") == "password_login_comment":
            lines = t["body"].split("\n") if t.get("body") else []
            try:
                v.check_artifact_text("ssh_sudo", "password_login_comment", lines)
            except v.ValidationError as exc:
                raise RenderError(f"ssh_sudo.password_login_comment: {exc.reason}") from None
            return lines
    return []


def _region(entries: list, comment: list[str]) -> list[str]:
    lines = ["HOSTS = {"]
    for secret, names, before, _login in entries:
        lines += ["    " + c for c in before]
        lines.append(f"    {_lit(secret)}: (" + ", ".join(_lit(n) for n in names) + "),")
    lines.append("}")
    lines += comment
    login = [_lit(secret) for secret, _names, _before, flag in entries if flag]
    lines.append("PASSWORD_LOGIN = " + ("{" + ", ".join(login) + "}" if login else "set()"))
    return lines


def _verify_region(region: str, entries: list) -> None:
    try:
        tree = ast.parse(region)
        values = {node.targets[0].id: ast.literal_eval(node.value) for node in tree.body}
    except (SyntaxError, ValueError, AttributeError, TypeError, IndexError):
        raise RenderError("the region is not two literal assignments") from None
    want_hosts = {secret: tuple(names) for secret, names, _c, _l in entries}
    want_login = {secret for secret, _n, _c, flag in entries if flag}
    if values != {"HOSTS": want_hosts, "PASSWORD_LOGIN": want_login}:
        raise RenderError("the region evaluates to different values")


def render_ssh_sudo(template: str, snapshot: dict) -> str:
    try:
        old = parser.parse(template)
    except ParseError as exc:
        raise RenderError(f"the template has no valid region (line {exc.line_no})") from None
    entries, comment = _entries(snapshot), _slot(snapshot)
    region = "\n".join(_region(entries, comment))
    if template[old.start : old.end].endswith("\n"):
        region += "\n"
    _verify_region(region, entries)
    text = template[: old.start] + region + template[old.end :]
    try:
        ast.parse(text)
    except SyntaxError:
        raise RenderError("the file is no longer valid Python") from None
    try:
        new = parser.parse(text)
    except ParseError as exc:
        raise RenderError(f"output does not re-parse (line {exc.line_no})") from None
    got = [(e.secret_name, e.names, e.comment_before, e.password_login) for e in new.entries]
    if (
        got != entries
        or new.password_login_comment != comment
        or new.prefix != old.prefix
        or new.suffix != old.suffix
    ):
        raise RenderError("output re-parses to a different structure")
    return text


def write_ssh_sudo(
    target: str | os.PathLike,
    snapshot: dict,
    *,
    state_dir: str | os.PathLike | None,
    live: bool = False,
    template: str | None = None,
) -> str:
    """Region replacement into the current file (or TEMPLATE), then atomic write. 'written' | 'unchanged'.

    B10:u1: the file is read byte-exact (newline=""), so a CRLF file is refused by the parser instead of being
    rewritten as LF; the target is read again right before the write and a change made meanwhile (another
    writer) is a RenderError - nothing is overwritten.
    """
    current = None
    if template is None:
        if not os.path.isfile(target):
            raise RenderError("ssh-sudo needs its template: the target is missing and no template was given")
        current = _read_exact(target)
        template = current
    text = render_ssh_sudo(template, snapshot)
    if current is not None and _read_exact(target) != current:
        raise RenderError("ssh-sudo changed while it was rendered; run again")
    return atomic.write(target, text, state_dir=state_dir, artifact="ssh_sudo", live=live)


def _read_exact(target: str | os.PathLike) -> str:
    with open(target, encoding="utf-8", newline="") as fh:
        return fh.read()
