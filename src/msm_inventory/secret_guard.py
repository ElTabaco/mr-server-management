"""Secret guard (plan 1.2, D7, e13; B2 rework s1/s2/r9). Stdlib only.

The SAME rules are implemented by the DB trigger msm_reject_secrets (migrations/0003_guards.sql); one
corpus (tests/data/secret_corpus.json) is tested against both. Every regex below is copied verbatim into 0003
and uses only ASCII classes, so Python `re` and PostgreSQL ARE agree (no shorthand classes, no re.I).

Keys - rejected whatever the value (fail closed):
- normalize_key(): non-ASCII-alphanumerics -> '_', camelCase boundaries -> '_', ASCII lower-case, '_' runs
  collapsed and trimmed ('privateKey', 'API-Key', 'password ' -> 'private_key', 'api_key', 'password');
- rejected when the compact form (no '_') contains one of SECRET_SUBSTRINGS, or a '_' token is one of
  SECRET_TOKENS - UNLESS the last token names a reference/metadata field (REF_SUFFIXES: 'sudo_secret_ref',
  'token_helper', 'password_login', 'api_key_env', ...);
- a key whose text is itself secret-shaped (value rule) is rejected too.
Values (str; bytes are decoded as latin-1 first) - rejected when they contain:
- a PEM private-key header in any letter case; a well-known token shape (GitHub ghp_/gho_/ghu_/ghs_/ghr_,
  github_pat_, GitLab glpat-, Slack xox?-, sk-..., AWS AKIA...); a JWT (eyJ...eyJ...);
- after blanking SSH fingerprints ('SHA256:' + 43 base64): any run of >= 40 chars of [A-Za-z0-9+/_-] (whatever
  surrounds it: newline, 'key=', 'Bearer ', text), EXCEPT a run that is lower-case hex of length 40 or
  64 (git SHA-1, sha256), or, when no alphanumeric stretch is longer than 32, a separated identifier of >= 3
  words (IDENT_RE: 'llm-gpu-server-...', 'MR_ALPHA_..._PASSWORD') or a path of >= 2 segments made of such
  words (PATH_RE). Random base64 never consists of such words, so a '/'-prefixed secret is no longer exempt.
Messages carry the JSON path only, never the value.
"""

from __future__ import annotations

import re

__all__ = ["SecretRejected", "check", "is_secret_key", "is_secret_value", "normalize_key"]

SECRET_SUBSTRINGS = (
    "password",
    "passwd",
    "passphrase",
    "secret",
    "privatekey",
    "apikey",
    "accesskey",
    "authtoken",
    "credential",
    "cookie",
    "bearer",
)
SECRET_TOKENS = ("pass", "pwd", "token", "auth", "session", "sessionid", "creds", "jwt")
REF_SUFFIXES = (
    "ref",
    "refs",
    "name",
    "names",
    "env",
    "var",
    "helper",
    "path",
    "file",
    "login",
    "rotated",
    "method",
    "type",
    "count",
)

# --- regexes shared verbatim with 0003 (ASCII classes only) ---
NON_ALNUM_RE = r"[^A-Za-z0-9]+"
CAMEL1_RE = r"([a-z0-9])([A-Z])"
CAMEL2_RE = r"([A-Z])([A-Z][a-z])"
PEM_RE = r"[Bb][Ee][Gg][Ii][Nn] [A-Za-z ]*[Pp][Rr][Ii][Vv][Aa][Tt][Ee] [Kk][Ee][Yy]"
VENDOR_SHAPE_RE = (
    r"(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}|sk-(?=[A-Za-z0-9_-]*[A-Z0-9])[A-Za-z0-9_-]{20,}|AKIA[0-9A-Z]{16}(?![0-9A-Z]))"
)
JWT_RE = r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}[.]eyJ[A-Za-z0-9_-]{8,}[.]"
FINGERPRINT_RE = r"SHA256:[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/_-])"
RUN_RE = r"[A-Za-z0-9+/_-]{40,}"
HEX_DIGEST_RE = r"^([0-9a-f]{40}|[0-9a-f]{64})$"
LONG_STRETCH_RE = r"[A-Za-z0-9]{33,}"
_W = r"(?:[A-Z]?[a-z0-9]*[a-z][a-z0-9]*|[A-Z0-9]+)"
IDENT_RE = rf"^{_W}(?:[_-]+{_W}){{2,}}$"
PATH_RE = rf"^/*{_W}(?:[_-]+{_W})*(?:/+{_W}(?:[_-]+{_W})*)+/*$"

_non_alnum = re.compile(NON_ALNUM_RE)
_camel1 = re.compile(CAMEL1_RE)
_camel2 = re.compile(CAMEL2_RE)
_pem = re.compile(PEM_RE)
_vendor_shape = re.compile(VENDOR_SHAPE_RE)
_jwt = re.compile(JWT_RE)
_fingerprint = re.compile(FINGERPRINT_RE)
_run = re.compile(RUN_RE)
_hex = re.compile(HEX_DIGEST_RE)
_long = re.compile(LONG_STRETCH_RE)
_ident = re.compile(IDENT_RE)
_path = re.compile(PATH_RE)
REDACTED_KEY = "<secret-shaped key>"


class SecretRejected(ValueError):
    def __init__(self, path: str):
        super().__init__(f"secret-shaped value refused at {path}")
        self.path = path


def normalize_key(key: str) -> str:
    k = _non_alnum.sub("_", key)
    k = _camel2.sub(r"\1_\2", _camel1.sub(r"\1_\2", k))
    return re.sub("_+", "_", k.lower()).strip("_")


def is_secret_key(key: str) -> bool:
    norm = normalize_key(key)
    tokens = norm.split("_")
    if len(tokens) > 1 and tokens[-1] in REF_SUFFIXES:
        return False
    compact = norm.replace("_", "")
    return any(s in compact for s in SECRET_SUBSTRINGS) or any(t in SECRET_TOKENS for t in tokens)


def _exempt_run(run: str) -> bool:
    if _hex.match(run):
        return True
    return not _long.search(run) and bool(_ident.match(run) or _path.match(run))


def is_secret_value(value: str | bytes | bytearray) -> bool:
    if isinstance(value, bytes | bytearray):
        value = bytes(value).decode("latin-1")
    if _pem.search(value) or _vendor_shape.search(value) or _jwt.search(value):
        return True
    scrubbed = _fingerprint.sub(" ", value)
    return any(not _exempt_run(m.group(0)) for m in _run.finditer(scrubbed))


def check(obj: object, path: str = "$") -> None:
    """Walk dicts/lists; raise SecretRejected(path) at the first secret-named key or secret-shaped value."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            if isinstance(key, str) and is_secret_value(key):
                raise SecretRejected(f"{path}.{REDACTED_KEY}")  # never echo a secret-shaped key
            sub = f"{path}.{key}"
            if isinstance(key, str) and is_secret_key(key):
                raise SecretRejected(sub)
            check(value, sub)
    elif isinstance(obj, list | tuple):
        for i, value in enumerate(obj):
            check(value, f"{path}[{i}]")
    elif isinstance(obj, str | bytes | bytearray) and is_secret_value(obj):
        raise SecretRejected(path)
