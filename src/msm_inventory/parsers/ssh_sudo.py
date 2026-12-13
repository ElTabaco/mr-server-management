"""ssh-sudo HOSTS / PASSWORD_LOGIN region parser (plan 0 fact 4, 1.3, 1.5; T20). Stdlib only.

The managed region runs from the line `HOSTS = {` to the end of the `PASSWORD_LOGIN = {...}` statement
(a one-line or multi-line set literal, or `set()`); everything before and after it is kept verbatim
(`prefix`, `suffix`). Exactly one region: a second `HOSTS = ` or `PASSWORD_LOGIN = ` line -> ParseError.

Inside `HOSTS = {` ... `}` every line is either a 4-space comment (attached to the NEXT entry) or one entry
`    "<SECRET_NAME>": ("name", "alias"[, "ip"]),`, read with ast.literal_eval only (never eval): the key is a
secret NAME (validate.check_secret_name, never a value), the value a tuple of 2-3 SSH patterns. Between `}`
and `PASSWORD_LOGIN` only comment lines are allowed (`password_login_comment`). PASSWORD_LOGIN order is taken
from the source tokens (a set literal has no order); each name must be a HOSTS key. Blank lines, dangling
comments, duplicate keys or anything else -> ParseError(line_no, rule) - never the value.
"""

from __future__ import annotations

import ast
import io
import re
import tokenize
from dataclasses import dataclass, field

from msm_inventory import validate
from msm_inventory.parsers.errors import ParseError

__all__ = ["SshSudo", "SudoEntry", "parse"]

_HOSTS_RE = re.compile(r"HOSTS\s*=")
_LOGIN_RE = re.compile(r"PASSWORD_LOGIN\s*=")
_ENTRY_RE = re.compile(r'    "[^"\n]*": \(.*\),')
# the line rule is validate.SSH_SUDO_COMMENT_RE (stored stripped, checked by check_ssh_sudo_comment)
_COMMENT_RE = re.compile("    " + validate.SSH_SUDO_COMMENT_RE.pattern)


@dataclass
class SudoEntry:
    secret_name: str
    names: list[str]
    comment_before: list[str] = field(default_factory=list)
    password_login: bool = False
    line_no: int = 0


@dataclass
class SshSudo:
    prefix: str
    suffix: str
    start: int
    end: int
    start_line: int
    end_line: int
    entries: list[SudoEntry] = field(default_factory=list)
    password_login: list[str] = field(default_factory=list)
    password_login_comment: list[str] = field(default_factory=list)

    def secret_name_for(self, host: str) -> str | None:
        """Like the tool: the first entry whose names contain HOST."""
        return next((e.secret_name for e in self.entries if host in e.names), None)


def _entry(line: str, line_no: int) -> tuple[str, list[str]]:
    if not _ENTRY_RE.fullmatch(line):
        raise ParseError(line_no, 'entry must be 4 spaces + "<SECRET_NAME>": (names...),')
    # B4B5:r4 - check the shape BEFORE evaluating: exactly one dict item, a str key, a tuple of str constants
    # (two items on one line, or the same key twice, would otherwise crash or drop a tuple silently).
    try:
        tree = ast.parse("{" + line.strip().rstrip(",") + "}", mode="eval").body
    except (ValueError, SyntaxError, TypeError, MemoryError, RecursionError):
        raise ParseError(line_no, "entry is not a literal 'name: tuple of strings'") from None
    if not (
        isinstance(tree, ast.Dict)
        and len(tree.keys) == 1
        and isinstance(tree.keys[0], ast.Constant)
        and isinstance(tree.keys[0].value, str)
        and isinstance(tree.values[0], ast.Tuple)
        and all(isinstance(e, ast.Constant) and isinstance(e.value, str) for e in tree.values[0].elts)
    ):
        raise ParseError(line_no, "entry must be exactly one 'NAME: tuple of strings' item")
    key, value = tree.keys[0].value, tuple(e.value for e in tree.values[0].elts)
    # B4B5:r7 - only the canonical form (the form a regeneration writes) is accepted, so cmp-equal holds.
    canonical = f'    "{key}": (' + ", ".join(f'"{n}"' for n in value) + "),"
    if line != canonical:
        raise ParseError(line_no, 'entry is not in the canonical form    "NAME": ("a", "b"),')
    try:
        validate.check_secret_name(key)
    except validate.ValidationError:
        raise ParseError(line_no, "entry key must be a secret NAME (^[A-Z][A-Z0-9_]{2,63}$)") from None
    if not isinstance(value, tuple) or not 2 <= len(value) <= 3:
        raise ParseError(line_no, "entry value must be a tuple of 2 or 3 names")
    try:
        for name in value:
            validate.check_ssh_pattern(name)
    except validate.ValidationError:
        raise ParseError(line_no, "entry names must be host/alias names or IPv4 addresses") from None
    return key, list(value)


def _login_names(statement: str, first_line: int) -> list[str]:
    rhs = statement.split("=", 1)[1].strip()
    if rhs == "set()":
        return []
    if not (rhs.startswith("{") and rhs.endswith("}")):
        raise ParseError(first_line, "PASSWORD_LOGIN must be a set literal of strings or set()")
    names: list[str] = []
    expect_value = True
    try:
        tokens = list(tokenize.generate_tokens(io.StringIO(rhs[1:-1]).readline))
    except (tokenize.TokenError, SyntaxError):
        raise ParseError(first_line, "PASSWORD_LOGIN cannot be tokenized") from None
    for tok in tokens:
        if tok.type in (tokenize.NL, tokenize.NEWLINE, tokenize.ENDMARKER, tokenize.INDENT, tokenize.DEDENT):
            continue
        line_no = first_line + tok.start[0] - 1
        if tok.type == tokenize.STRING and expect_value:
            value = ast.literal_eval(tok.string)
            if not isinstance(value, str):
                raise ParseError(line_no, "PASSWORD_LOGIN holds strings only")
            names.append(value)
            expect_value = False
        elif tok.type == tokenize.OP and tok.string == "," and not expect_value:
            expect_value = True
        else:
            raise ParseError(line_no, "PASSWORD_LOGIN must be a set literal of strings (no comments)")
    if not names:
        raise ParseError(first_line, "an empty PASSWORD_LOGIN is written set() ('{}' is a dict)")
    if len(names) != len(set(names)):
        raise ParseError(first_line, "duplicate name in PASSWORD_LOGIN")
    return names


def parse(text: str) -> SshSudo:
    lines = text.split("\n")
    starts = [i for i, line in enumerate(lines) if _HOSTS_RE.match(line)]
    logins = [i for i, line in enumerate(lines) if _LOGIN_RE.match(line)]
    if not starts or not logins:
        raise ParseError(len(lines), "HOSTS / PASSWORD_LOGIN region missing")
    for extra in sorted(starts[1:] + logins[1:])[:1]:
        raise ParseError(extra + 1, "more than one HOSTS / PASSWORD_LOGIN region")
    first, login = starts[0], logins[0]
    if lines[first] != "HOSTS = {":
        raise ParseError(first + 1, "region must start with 'HOSTS = {'")
    if login < first:
        raise ParseError(login + 1, "PASSWORD_LOGIN must follow HOSTS")
    entries: list[SudoEntry] = []
    pending: list[str] = []
    pending_line = 0
    i = first + 1
    while True:
        if i >= login:
            raise ParseError(first + 1, "HOSTS dict is not closed by '}' before PASSWORD_LOGIN")
        line, line_no = lines[i], i + 1
        if line == "}":
            break
        if _COMMENT_RE.fullmatch(line):
            try:
                validate.check_ssh_sudo_comment(line.strip())
            except validate.ValidationError as exc:
                raise ParseError(line_no, f"comment: {exc.reason}") from None
            if not pending:
                pending_line = line_no
            pending.append(line.strip())
        else:
            key, names = _entry(line, line_no)
            if any(e.secret_name == key for e in entries):
                raise ParseError(line_no, "duplicate secret NAME in HOSTS")
            entries.append(SudoEntry(key, names, pending, False, line_no))
            pending = []
        i += 1
    if pending:
        raise ParseError(pending_line, "comment line without a following entry")
    comment: list[str] = []
    for j in range(i + 1, login):
        if not lines[j].startswith("#"):
            raise ParseError(j + 1, "only comment lines may sit between HOSTS and PASSWORD_LOGIN")
        try:
            comment.append(validate.check_comment(lines[j]))
        except validate.ValidationError as exc:
            raise ParseError(j + 1, f"comment: {exc.reason}") from None
    end = login
    statement = lines[login]
    if statement.rstrip().endswith("{") or ("{" in statement and "}" not in statement):
        while "}" not in lines[end]:
            end += 1
            if end >= len(lines):
                raise ParseError(login + 1, "PASSWORD_LOGIN set is not closed")
        statement = "\n".join(lines[login : end + 1])
    if not lines[end].rstrip().endswith(("}", "set()")):
        raise ParseError(end + 1, "PASSWORD_LOGIN statement must end the line")
    try:
        ast.parse("\n".join(lines[first : end + 1]))
    except SyntaxError:
        raise ParseError(first + 1, "region is not valid Python") from None
    login_names = _login_names(statement, login + 1)
    known = {e.secret_name for e in entries}
    if not set(login_names) <= known:
        raise ParseError(login + 1, "PASSWORD_LOGIN names a secret NAME that is not in HOSTS")
    for e in entries:
        e.password_login = e.secret_name in login_names
    start = sum(len(line) + 1 for line in lines[:first])
    stop = sum(len(line) + 1 for line in lines[: end + 1])
    if end + 1 == len(lines):  # region is the last line and has no newline
        stop -= 1
    return SshSudo(
        prefix=text[:start],
        suffix=text[stop:],
        start=start,
        end=stop,
        start_line=first + 1,
        end_line=end + 1,
        entries=entries,
        password_login=login_names,
        password_login_comment=comment,
    )
