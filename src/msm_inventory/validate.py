"""Per-kind validation rules (plan 1.5, e2). Stdlib only: used by the API, builder, generators and CLI.

Every check_* function returns the value unchanged or raises ValidationError. Error messages name the kind and
the broken rule, never the value (values may be secret-shaped or real host data).
"""

from __future__ import annotations

import html
import ipaddress
import json
import math
import re
from collections.abc import Callable, Iterable

__all__ = [
    "ATTRIBUTE_KEY_RE",
    "KINDS",
    "NAME_RE",
    "RESERVED_EXCEPTION_KEYS",
    "RESERVED_EXTRA_KEYS",
    "SSH_OPTION_KEYWORDS",
    "SSH_SUDO_COMMENT_RE",
    "NOTE_MAX",
    "TEXT_MAX",
    "ValidationError",
    "check",
    "check_alias",
    "check_api_markdown_cell",
    "check_artifact_text",
    "check_attribute_key",
    "check_comment",
    "check_exception_id",
    "check_journal_text",
    "check_group_name",
    "check_host_name",
    "check_markdown_cell",
    "check_record_name",
    "check_registry_key",
    "check_registry_value",
    "check_secret_name",
    "check_ssh_keyword",
    "check_ssh_option",
    "check_ssh_pattern",
    "check_ssh_sudo_comment",
    "check_note",
    "check_text",
    "escape_markdown_cell",
    "is_ssh_host_comment_start",
    "refuse_active_markdown",
    "rename_ssh_host_comment",
]

NAME_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
SECRET_NAME_RE = re.compile(r"[A-Z][A-Z0-9_]{2,63}")
ATTRIBUTE_KEY_RE = re.compile(r"[a-z][a-z0-9_]{0,63}")
USER_RE = re.compile(r"[a-z_][a-z0-9_-]{0,31}")
ABS_PATH_RE = re.compile(r"/[A-Za-z0-9._/-]+")
INT_RE = re.compile(r"[0-9]{1,5}")
DNS_LABEL = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
DNS_NAME_RE = re.compile(rf"{DNS_LABEL}(?:\.{DNS_LABEL})*")
# C0 (incl. tab), DEL, C1, U+2028/2029 line/paragraph separators, and (B2 rework v2) zero-width / bidi
# controls (U+200B-200F, U+202A-202E, U+2060-2064, U+2066-206F, U+FEFF: Trojan-Source style text; B4B5:v3
# also U+061C ARABIC LETTER MARK and U+180E MONGOLIAN VOWEL SEPARATOR).
# Mirrored by msm_single_line in 0001.
FORBIDDEN_CHARS_RE = re.compile(
    "[\x00-\x1f\x7f-\x9f\u061c\u180e\u2028\u2029\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]"
)
TEXT_MAX = 2000
NOTE_MAX = 16384  # B11-D1: free-text note leaves of an LLM record (identifiers and owner texts keep TEXT_MAX)


class ValidationError(ValueError):
    """A value broke the rule of its kind. `kind` and `reason` never contain the value."""

    def __init__(self, kind: str, reason: str):
        super().__init__(f"{kind}: {reason}")
        self.kind = kind
        self.reason = reason


def _string(kind: str, value: object) -> str:
    if not isinstance(value, str):
        raise ValidationError(kind, "must be a string")
    return value


def _name(kind: str, value: object) -> str:
    s = _string(kind, value)
    if not NAME_RE.fullmatch(s):
        raise ValidationError(kind, "must match ^[a-z0-9][a-z0-9._-]{0,62}$")
    return s


def check_host_name(value: object) -> str:
    return _name("host_name", value)


def check_alias(value: object) -> str:
    return _name("alias", value)


def check_group_name(value: object) -> str:
    return _name("group_name", value)


def check_exception_id(value: object) -> str:
    return _name("exception_id", value)


def check_record_name(value: object) -> str:
    return _name("record_name", value)


def _is_ipv4(s: str) -> bool:
    try:
        ipaddress.IPv4Address(s)
    except ValueError:
        return False
    return True


def check_ssh_pattern(value: object, *, defaults: bool = False) -> str:
    s = _string("ssh_pattern", value)
    if defaults and s == "*":
        return s
    if NAME_RE.fullmatch(s) or _is_ipv4(s):
        return s
    raise ValidationError(
        "ssh_pattern", "must be a host/alias name or an IPv4 address ('*' only in defaults)"
    )


def _yes_no(kind: str, s: str) -> None:
    if s not in ("yes", "no"):
        raise ValidationError(kind, "must be yes or no")


def _hostname(kind: str, s: str) -> None:
    if not (_is_ipv4(s) or (len(s) <= 253 and DNS_NAME_RE.fullmatch(s))):
        raise ValidationError(kind, "must be a DNS host name or an IPv4 address")


def _regex(rx: re.Pattern[str], rule: str) -> Callable[[str, str], None]:
    def check_value(kind: str, s: str) -> None:
        if not rx.fullmatch(s):
            raise ValidationError(kind, f"must match ^{rule}$")

    return check_value


def _preferred_auth(kind: str, s: str) -> None:
    methods = s.split(",")
    allowed = {"publickey", "password", "keyboard-interactive"}
    if not s or not set(methods) <= allowed or len(set(methods)) != len(methods):
        raise ValidationError(kind, "must be a comma list of publickey,password,keyboard-interactive")


def _strict_host_key(kind: str, s: str) -> None:
    if s not in ("yes", "no", "accept-new"):
        raise ValidationError(kind, "must be yes, no or accept-new")


def _host_key_alias(kind: str, s: str) -> None:
    if not NAME_RE.fullmatch(s):
        raise ValidationError(kind, "must follow the host name rule")


_path = _regex(ABS_PATH_RE, "/[A-Za-z0-9._/-]+")
_int = _regex(INT_RE, "[0-9]{1,5}")

# Canonical spelling -> value rule. ProxyCommand, LocalCommand, Match, Include, RemoteCommand and
# PermitLocalCommand are deliberately absent and can never be stored or rendered.
SSH_OPTION_KEYWORDS: dict[str, Callable[[str, str], None]] = {
    "HostName": _hostname,
    "User": _regex(USER_RE, "[a-z_][a-z0-9_-]{0,31}"),
    "IdentityFile": _path,
    "UserKnownHostsFile": _path,
    "IdentitiesOnly": _yes_no,
    "PubkeyAuthentication": _yes_no,
    "PasswordAuthentication": _yes_no,
    "BatchMode": _yes_no,
    "PreferredAuthentications": _preferred_auth,
    "StrictHostKeyChecking": _strict_host_key,
    "ConnectTimeout": _int,
    "ServerAliveInterval": _int,
    "HostKeyAlias": _host_key_alias,
}
_KEYWORD_BY_LOWER = {k.lower(): k for k in SSH_OPTION_KEYWORDS}


def check_ssh_keyword(value: object) -> str:
    s = _string("ssh_keyword", value)
    if not s.isascii() or s.lower() not in _KEYWORD_BY_LOWER:  # U+212A KELVIN SIGN lowercases to 'k' (v1)
        raise ValidationError("ssh_keyword", "keyword is not in the allowlist")
    return s


def check_ssh_option(keyword: object, value: object) -> str:
    """Validate VALUE for the SSH option KEYWORD (keyword matched case-insensitively, like ssh)."""
    kw = check_ssh_keyword(keyword)
    canonical = _KEYWORD_BY_LOWER[kw.lower()]
    kind = f"ssh_option.{canonical}"
    s = _string(kind, value)
    SSH_OPTION_KEYWORDS[canonical](kind, s)
    return s


def check_secret_name(value: object) -> str:
    s = _string("secret_name", value)
    if not SECRET_NAME_RE.fullmatch(s):
        raise ValidationError("secret_name", "must match ^[A-Z][A-Z0-9_]{2,63}$")
    return s


def check_attribute_key(value: object) -> str:
    s = _string("attribute_key", value)
    if not ATTRIBUTE_KEY_RE.fullmatch(s):
        raise ValidationError("attribute_key", "must match ^[a-z][a-z0-9_]{0,63}$")
    return s


# B10:k1: the registry's own words are never a lock.extra key or an exception field key - a loader that
# ignores indentation would read `default_state:` inside a host item as the registry default.
REGISTRY_TOP_KEYS = frozenset({"version", "default_state", "hosts", "exceptions"})
REGISTRY_HOST_KEYS = frozenset(
    {"name", "aliases", "ip", "group", "state", "unlocked_for", "unlocked_by_text", "unlocked_at"}
)
RESERVED_EXTRA_KEYS = REGISTRY_TOP_KEYS | REGISTRY_HOST_KEYS
RESERVED_EXCEPTION_KEYS = REGISTRY_TOP_KEYS | {"id"}


def check_registry_key(value: object, where: str) -> str:
    """An attribute key that is not a registry word; WHERE is 'extra' (lock.extra) or 'exception' (fields)."""
    s = check_attribute_key(value)
    if s in (RESERVED_EXTRA_KEYS if where == "extra" else RESERVED_EXCEPTION_KEYS):
        raise ValidationError("registry_key", "is a word of the registry format itself")
    return s


def _single_line(kind: str, value: object, limit: int = TEXT_MAX) -> str:
    s = _string(kind, value)
    if len(s) > limit:
        raise ValidationError(kind, f"longer than {limit} characters")
    if FORBIDDEN_CHARS_RE.search(s):
        raise ValidationError(kind, "contains a control character or a line/paragraph separator")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise ValidationError(kind, "contains a lone surrogate (not encodable as UTF-8)") from None
    return s


def check_text(value: object) -> str:
    """Single-line text (owner texts, notes): no C0/C1/DEL, no U+2028/2029, <= 2000 chars."""
    return _single_line("text", value)


JOURNAL_FORBIDDEN_RE = re.compile(
    "[\x00-\x09\x0b-\x1f\x7f-\x9f\u061c\u180e\u2028\u2029\u200b-\u200f\u202a-\u202e\u2060-\u2064\u2066-\u206f\ufeff]"
)


def check_journal_text(value: object) -> str:
    """B16-D1 (b): a free-text value of an audit journal line (task, authorization, previous_task, details).
    The rules of check_text, except that a LINE FEED is data: the owner's server-lock journals texts with a
    newline (JSON-escaped in audit.log). Every other control/separator character stays refused. Renderers of
    line-based formats must escape it. Mirrored by msm_journal_text in 0002."""
    s = _string("journal_text", value)
    if len(s) > TEXT_MAX:
        raise ValidationError("journal_text", f"longer than {TEXT_MAX} characters")
    if JOURNAL_FORBIDDEN_RE.search(s):
        raise ValidationError("journal_text", "contains a control character other than a line feed")
    try:
        s.encode("utf-8")
    except UnicodeEncodeError:
        raise ValidationError("journal_text", "contains a lone surrogate (not encodable as UTF-8)") from None
    return s


def check_note(value: object) -> str:
    """Single-line free-text note (B11-D1: string leaves of an LLM record such as history details): the rules
    of check_text with the cap NOTE_MAX (16384). Not a KINDS entry: only the LLM record paths use it."""
    return _single_line("note", value, NOTE_MAX)


def check_comment(value: object) -> str:
    """A stored comment line, '#' included (B4B5:c1): generators emit it verbatim, so it must start with
    '#' - then the line is inert in every renderer (SSH config, Python ssh-sudo, YAML).
    Mirrored by msm_comment_ok."""
    s = _single_line("comment", value)
    if not s.startswith("#"):
        raise ValidationError("comment", "a comment line must start with '#'")
    return s


SSH_SUDO_COMMENT_RE = re.compile(r"#(?: .*)?")


def check_ssh_sudo_comment(value: object) -> str:
    """An ssh-sudo HOSTS comment line (issue #14, I14:r1): a comment that is '#' alone or '# ' + text, without
    trailing whitespace. parsers/ssh_sudo reads `    #` + (nothing | ' ...') and stores the line stripped, so
    any other line does not round-trip and the generator refuses the file. Shared by the parser, the
    generator, snapshot.validate and the API's comment_before write."""
    s = check_comment(value)
    if not SSH_SUDO_COMMENT_RE.fullmatch(s) or s != s.strip():
        raise ValidationError(
            "comment", "an ssh_sudo comment line is '#' or '# text' without trailing whitespace"
        )
    return s


def _ssh_host_comment_lead(names: Iterable[str]) -> re.Pattern[str]:
    """`# <one of NAMES>` + the end or a non-word character, at the start of a line (match()). Longest name
    first, so a rename rewrites the whole name. Not `\\b`: a name may end in '-' or '.', where a word
    boundary means the opposite (REL-2)."""
    alternation = "|".join(re.escape(n) for n in sorted(names, key=len, reverse=True))
    return re.compile(r"# (" + alternation + r")(?!\w)")


def is_ssh_host_comment_start(line: str, names: list[str]) -> bool:
    """The SSH config comment split rule (parsers/ssh_config): a host's comment run starts at the first line
    `# <one of its Host patterns>` followed by the end or a non-word character. Shared with the API's
    comment_before write (issue #14) so a stored comment always re-parses to its host, and with the rename
    (rename_ssh_host_comment), which keeps such a line a start for the new name. The patterns are escaped
    literals (no backtracking beyond the alternation); no names -> False."""
    if not names:
        return False
    return _ssh_host_comment_lead(names).match(line) is not None


def rename_ssh_host_comment(line: str, tokens: dict[str, str], patterns: Iterable[str]) -> str:
    """T59B / REL-2: rewrite the leading `# <old>` of a host's ssh_config comment line to `# <new>` (TOKENS:
    old -> new name/alias) by the split rule above; the rest of the line stays free text. I14:r13 / REL-7: the
    lead is matched over the entry's OLD Host patterns only (PATTERNS - the set the parser and PUT
    .../artifacts/ssh_config use; longest first) and rewritten only when the matched pattern is itself
    renamed. A host name or alias that is no Host pattern never decides, and a renamed pattern that is only a
    prefix of an unchanged longer pattern ('mr-eta' in '# mr-eta-device ...') leaves the line alone. So a line
    that starts the host's comment before the rename starts it after: either it is unchanged and its pattern
    is kept, or its pattern became TOKENS[pattern] and the character after it is unchanged."""
    if not tokens or not patterns:
        return line
    m = _ssh_host_comment_lead(patterns).match(line)
    if m is None or m.group(1) not in tokens:
        return line
    return "# " + tokens[m.group(1)] + line[m.end() :]


SSH_DEFAULTS_LINE_RE = re.compile(r"    ([A-Za-z]+) ([^ ]+)")


def check_artifact_text(artifact: str, slot: str, lines: list[str]) -> None:
    """The renderer grammar of an artifact-text slot (B4B5:c1). ssh_config.defaults: 'Host *' then
    '    Keyword value' lines with an allowlisted option; llm_registry.header and lock_registry.header:
    comment lines optionally followed by blank lines (B10-D2, B16-D1 (c)); every other slot (ssh_config.header
    included): comment lines only.
    Mirrored by msm_artifact_text_ok in 0001."""
    for line in lines:
        _single_line("artifact_text", line)
    if slot == "header" and artifact in ("llm_registry", "lock_registry"):  # B10-D2, B16-D1 (c): comments,
        # then blank lines only (the owner's tools write a blank line after their header)
        body = list(lines)
        while body and body[-1] == "":
            body.pop()
        if len(body) != len(lines) and not body:
            raise ValidationError(
                "artifact_text", f"{artifact}.header blank lines must follow a comment line"
            )
        lines = body
    if (artifact, slot) != ("ssh_config", "defaults"):
        for line in lines:
            if not line.startswith("#"):
                raise ValidationError("artifact_text", f"{artifact}.{slot} may contain comment lines only")
        return
    if not lines or lines[0] != "Host *":
        raise ValidationError("artifact_text", "ssh_config.defaults must be one 'Host *' block")
    for line in lines[1:]:
        m = SSH_DEFAULTS_LINE_RE.fullmatch(line)
        if not m:
            raise ValidationError("artifact_text", "defaults lines must be '    Keyword value'")
        check_ssh_option(m.group(1), m.group(2))


def check_markdown_cell(value: object) -> str:
    s = _single_line("markdown_cell", value)
    if "<!--" in s or "-->" in s:
        raise ValidationError("markdown_cell", "must not contain an HTML comment marker")
    return s


# SEC-3: active Markdown / HTML in text written through the API - a raw tag, comment, declaration or
# autolink ('<' + letter, '/', '!' or '?'; 'a < b' stays) and an image ('![' - a remote image is a tracker in
# the owner's vault note). Link targets are judged by _link_target_refused.
_ACTIVE_MARKDOWN_RE = re.compile(r"<[A-Za-z/!?]|!\[")
_LINK_TARGET_RE = re.compile(r"\]\(")
# after '](': what a renderer or browser drops in front of a URL - C0 controls, all Unicode white space (\s on
# str patterns: U+00A0, U+1680, U+2000-U+200A, U+2028, U+202F, U+205F, U+3000, ...; also from '&nbsp;' after
# decoding) and the zero-width characters U+200B-U+200D, U+2060, U+FEFF (audit SEC-3, cycle 4) - and
# CommonMark's pointy '<', then the target's head up to the first character that ends a scheme candidate;
# group 2 is ':' / '&' when one ends it. The prefix is greedy and everything after it always matches, so the
# zero-width characters both classes hold never cause backtracking (a zero-width character inside a head still
# makes it no scheme name: refused).
_TARGET_HEAD_RE = re.compile(
    r"[\x00-\x20<\s\u200b-\u200d\u2060\ufeff]*([^\x00-\x20/?#:&()\[\]<>\s\"']*)([:&]?)"
)
# I14:r18 / audit SEC-4: a link reference definition '[label]: target' at the start of a line - also behind
# indentation, block-quote '>' and list markers, where it still defines the label for the whole note. The
# label holds no unescaped bracket (CommonMark, markdown-it, python-markdown, marked) and may span lines (text
# is judged joined). Linear: the prefix alternatives are disjoint and stay on the line, a label stops at the
# next bracket.
_LINK_DEFINITION_RE = re.compile(
    r"^(?:[^\S\n]|>|[-*+]|\d{1,9}[.)])*\[(?:[^\[\]\\]|\\[\s\S])*\]:", re.MULTILINE
)
_SCHEME_NAME_RE = re.compile(r"[A-Za-z][A-Za-z0-9+.-]*")
_ALLOWED_SCHEMES = frozenset({"http", "https", "mailto"})
_UNESCAPE_ROUNDS = 8
# what a browser's URL parser drops anywhere: ASCII tab / LF / CR; a backslash is a CommonMark escape
_URL_IGNORED_RE = re.compile(r"[\t\n\r\\]")


def _decoded(s: str) -> str | None:
    """S with character references decoded (html.unescape - a superset of what CommonMark decodes in a link
    destination) until stable; None when still changing after _UNESCAPE_ROUNDS rounds (fail closed)."""
    for _ in range(_UNESCAPE_ROUNDS):
        decoded = html.unescape(s)
        if decoded == s:
            return s
        s = decoded
    return None


# I14:r20: refusal reasons of the link rule - fixed text that names the rule, never the value
_LINK_REASON_SCHEME = "a link target may only use the http, https or mailto scheme"
_LINK_REASON_NO_SCHEME = (
    "a link target without a scheme must have no ':' or '&' before its first '/', '?' or '#'"
    " (start a relative path with './')"
)
_LINK_REASON_NESTED = f"character references nested more than {_UNESCAPE_ROUNDS} levels deep"


def _link_target_refused(s: str) -> str | None:
    """I14:r14 / SEC-3: the reason when a link target of S has a scheme other than http / https / mailto,
    else None. Judged after decoding character references ('javascript&colon;', '&#106;avascript:'), dropping
    backslashes (a CommonMark escape) and what a browser's URL parser ignores, case-insensitively ('HTTPS://'
    passes). A target without a scheme passes only when no ':' and no '&' (a reference left after decoding,
    e.g. 'javascript&COLON;') comes before its first '/', '?' or '#' (a relative path or an anchor); anything
    else that looks like a scheme is refused - with _LINK_REASON_NO_SCHEME when the head is no scheme name
    (I14:r20: '[x](R&D.md)' -> './R&D.md'), _LINK_REASON_SCHEME when it is one. Linear: each head stops at the
    next bracket or parenthesis."""
    decoded = _decoded(s)
    if decoded is None:
        return _LINK_REASON_NESTED
    decoded = _URL_IGNORED_RE.sub("", decoded)
    for m in _LINK_TARGET_RE.finditer(decoded):
        head = _TARGET_HEAD_RE.match(decoded, m.end())
        if head is None or head.group(2) == "":
            continue
        if head.group(2) == "&" or not _SCHEME_NAME_RE.fullmatch(head.group(1)):
            return _LINK_REASON_NO_SCHEME
        if head.group(1).lower() not in _ALLOWED_SCHEMES:
            return _LINK_REASON_SCHEME
    return None


def _ends_inside_link_target(s: str) -> bool:
    """I14:r18: True when a line of S ends inside an inline link target - its last '](' has no ')' after it.
    CommonMark lets the target continue on the next line ('see [x](' + 'javascript:alert(1))')."""
    for line in s.split("\n"):
        start = line.rfind("](")
        if start >= 0 and ")" not in line[start + 2 :]:
            return True
    return False


def refuse_active_markdown(kind: str, s: str) -> str:
    """SEC-3 / SEC-4: plain text and links only - no raw HTML tag, no image, no link with a scheme other than
    http(s) / mailto (judged after decoding character references), no link reference definition and no line
    that ends inside a link target (I14:r18). Applied to text the API writes into the owner's
    Server-Groups.md: vault cells and a group's vault heading / intro / columns (imports keep their rules).
    S may hold several lines joined with '\\n' (a group's intro, one Markdown paragraph): a link target or a
    definition label that spans lines is judged as a whole. KIND names the rule in the error; the value is
    never echoed."""
    if _ACTIVE_MARKDOWN_RE.search(s):
        raise ValidationError(kind, "plain text and links only (no HTML tag, no image, no non-http(s) link)")
    reason = _link_target_refused(s)
    if reason is not None:
        raise ValidationError(kind, reason)
    if _LINK_DEFINITION_RE.search(s):
        raise ValidationError(kind, "no link reference definition ('[label]: ...' at the start of a line)")
    if _ends_inside_link_target(s):
        raise ValidationError(kind, "a link target must end on the line it starts on")
    return s


def check_api_markdown_cell(value: object) -> str:
    """A vault cell written through the API (PATCH .../vault-row, SEC-3): check_markdown_cell, and plain
    text and links only (refuse_active_markdown). Owner-written cells (the import) keep
    check_markdown_cell."""
    return refuse_active_markdown("markdown_cell", check_markdown_cell(value))


def escape_markdown_cell(value: object) -> str:
    """Validated cell text with '\\' and '|' escaped for a Markdown table (r11: a trailing backslash can
    no longer escape the cell separator)."""
    return check_markdown_cell(value).replace("\\", "\\\\").replace("|", "\\|")


def check_registry_value(value: object) -> object:
    """A server-lock registry value: JSON-renderable, strings single-line, and the dump never contains ' #'
    (server-lock's loader strips ' #...' from every line, which would silently truncate the value)."""

    def walk(v: object) -> None:
        if isinstance(v, float) and not math.isfinite(v):
            raise ValidationError("registry_value", "numbers must be finite")
        if v is None or isinstance(v, bool | int | float):
            return
        if isinstance(v, str):
            _single_line("registry_value", v)
        elif isinstance(v, list):
            for item in v:
                walk(item)
        elif isinstance(v, dict):
            for k, item in v.items():
                if not isinstance(k, str) or not ATTRIBUTE_KEY_RE.fullmatch(k):
                    raise ValidationError("registry_value", "mapping keys must match ^[a-z][a-z0-9_]{0,63}$")
                walk(item)
        else:
            raise ValidationError("registry_value", "must be JSON data")

    walk(value)
    if " #" in json.dumps(value, ensure_ascii=False):
        raise ValidationError("registry_value", "must not contain ' #'")
    return value


KINDS: dict[str, Callable[[object], object]] = {
    "host_name": check_host_name,
    "alias": check_alias,
    "group_name": check_group_name,
    "exception_id": check_exception_id,
    "record_name": check_record_name,
    "ssh_pattern": check_ssh_pattern,
    "ssh_keyword": check_ssh_keyword,
    "secret_name": check_secret_name,
    "attribute_key": check_attribute_key,
    "text": check_text,
    "comment": check_comment,
    "markdown_cell": check_markdown_cell,
    "registry_value": check_registry_value,
}


def check(kind: str, value: object) -> object:
    """Dispatch by kind name; 'ssh_option.<Keyword>' validates an option value. Unknown kind -> KeyError."""
    if kind.startswith("ssh_option."):
        return check_ssh_option(kind.split(".", 1)[1], value)
    return KINDS[kind](value)
