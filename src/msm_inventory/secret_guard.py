"""Secret guard (plan 1.2, D7, e13; B2 rework s1/s2/r9; B4B5 rework s3/s4). Stdlib only.

The SAME rules are implemented by the DB trigger msm_reject_secrets (migrations/0003_guards.sql); one
corpus (tests/data/secret_corpus.json) is tested against both. Every regex below is copied verbatim into 0003
and uses only ASCII classes, so Python `re` and PostgreSQL ARE agree (no shorthand classes, no re.I).

Linear time (B4B5:s3): no regex has nested or adjacent overlapping quantifiers; a rule that needs context is
done by token splitting (identifiers, paths, PEM headers, 'sk-' keys), every repeated rule prefix is anchored
by a look-behind so that one run is scanned once, values longer than MAX_VALUE_CHARS are refused outright and
runs longer than MAX_EXEMPT_RUN are never exempt. tests/test_secret_guard.py and tests/test_schema_guards.py
time 10k-character worst cases (< 50 ms each, Python and PostgreSQL).

Keys - rejected whatever the value (fail closed):
- normalize_key(): non-ASCII-alphanumerics -> '_', camelCase boundaries -> '_', ASCII lower-case, '_' runs
  collapsed and trimmed ('privateKey', 'API-Key', 'password ' -> 'private_key', 'api_key', 'password');
- rejected when the compact form (no '_') contains one of SECRET_SUBSTRINGS, a '_' token is one of
  SECRET_TOKENS, or the normalised key contains a KEY_PHRASE_RE phrase ('ssh_key', 'database_url',
  'proxy_authorization', ...) - UNLESS the last token names a reference/metadata field (REF_SUFFIXES:
  'sudo_secret_ref', 'token_helper', 'password_login', 'api_key_env', ...). The bare key 'authorization' is
  server-lock's approval text (audit.log) and stays allowed; HTTP credentials are caught by the value rule;
- a key whose text is itself secret-shaped (value rule) is rejected too.
Values (str; bytes are decoded as latin-1 first) - rejected when longer than MAX_VALUE_CHARS or containing:
- a PEM private-key header in any letter case ('begin ' ... 'private key' inside one [A-Za-z ] stretch);
- a well-known token shape (GitHub ghp_/gho_/ghu_/ghs_/ghr_, github_pat_, GitLab glpat-, Slack xox?-,
  AWS AKIA...; 'sk-' + >= 20 chars with an upper-case letter or a digit); a JWT (eyJ...eyJ...);
- URL userinfo with a password ('://user:pass@'); an 'Authorization: <scheme> <x>' header;
- after blanking SSH fingerprints ('SHA256:' + 43 base64): any run of >= 40 chars of [A-Za-z0-9+/_-] (whatever
  surrounds it: newline, 'key=', 'Bearer ', text), EXCEPT a run of at most MAX_EXEMPT_RUN chars that is
  lower-case hex of length 40 or 64 (git SHA-1, sha256), or, when no alphanumeric stretch is longer than 32,
  a separated identifier of >= 3 words ('llm-gpu-server-...', 'MR_ALPHA_..._PASSWORD') or a path of >= 2
  '/'-segments made of such words. A word is [A-Z0-9]+ or [A-Z]?[a-z0-9]+ with a lower-case letter; words
  are separated by [_-]+. P2-D7 (B3): in a PATH segment a word may also be CamelCase - at least
  MIN_CAMEL_HUMPS humps of CAMEL_HUMP_RE and nothing else ('ContainerManager', 'PhotoStation6'); identifiers
  keep the plain word rule. A hump carries at most 4 trailing digits (P2-D7 R8). P2-D7 R9: a word (plain or
  CamelCase, in a path or an identifier) of TOKEN_WORD_MIN+ characters with a digit (hex, base36, a long
  number) is a TOKEN, never a word ('/api/keys/<32 hex>/item' is refused; a long all-letter word stays a
  word). The DB copy of these rules is migrations/0005_survey_cpu_guard.sql.
Messages carry the JSON path only, never the value.
"""

from __future__ import annotations

import re

__all__ = ["SecretRejected", "check", "is_secret_key", "is_secret_value", "normalize_key"]

SECRET_SUBSTRINGS = (
    "password",
    "passwd",
    "passphrase",
    "passcode",
    "secret",
    "privatekey",
    "apikey",
    "accesskey",
    "authtoken",
    "credential",
    "cookie",
    "bearer",
)
SECRET_TOKENS = (
    "pass",
    "pwd",
    "pw",
    "pin",
    "otp",
    "psk",
    "dsn",
    "token",
    "auth",
    "session",
    "sessionid",
    "creds",
    "jwt",
)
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
MAX_VALUE_CHARS = 1048576
MAX_EXEMPT_RUN = 256
PEM_BEGIN = "begin "
PEM_KEY = "private key"

# --- regexes shared verbatim with 0003 (ASCII classes only, single quantifier per class run) ---
NON_ALNUM_RE = r"[^A-Za-z0-9]+"
CAMEL1_RE = r"([a-z0-9])([A-Z])"
CAMEL2_RE = r"([A-Z])([A-Z][a-z])"
KEY_PHRASE_RE = (
    r"(^|_)((ssh|signing|encryption|master)_key|database_url|connection_string|authorization_header)(_|$)"
    r"|(^|_)(proxy|http)_authorization$"
)
PEM_STRETCH_RE = r"[A-Za-z ]+"
VENDOR_SHAPE_RE = (
    r"(?<![A-Za-z0-9])(gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}|glpat-[A-Za-z0-9_-]{20,}"
    r"|xox[abposr]-[A-Za-z0-9-]{10,}|AKIA[0-9A-Z]{16}(?![0-9A-Z]))"
)
SK_RE = r"(?<![A-Za-z0-9])sk-([A-Za-z0-9_-]{20,})"
SK_STRONG_RE = r"[A-Z0-9]"
JWT_RE = r"(?<![A-Za-z0-9_-])eyJ[A-Za-z0-9_-]{8,}[.]eyJ[A-Za-z0-9_-]{8,}[.]"
URL_CRED_RE = r"://[^/@ :]*:[^/@ ]+@"
AUTH_HEADER_RE = r"(?<![A-Za-z])[Aa][Uu][Tt][Hh][Oo][Rr][Ii][Zz][Aa][Tt][Ii][Oo][Nn]: *[A-Za-z]+ +[^ ]"
FINGERPRINT_RE = r"SHA256:[A-Za-z0-9+/]{43}(?![A-Za-z0-9+/_-])"
RUN_RE = r"[A-Za-z0-9+/_-]{40,}"
HEX_DIGEST_RE = r"^([0-9a-f]{40}|[0-9a-f]{64})$"
LONG_STRETCH_RE = r"[A-Za-z0-9]{33,}"
WORD_UPPER_RE = r"^[A-Z0-9]+$"
WORD_LOWER_RE = r"^[A-Z]?[a-z0-9]+$"
HAS_LOWER_RE = r"[a-z]"
SEP_RE = r"[_-]+"
SLASH_RE = r"/+"
CAMEL_HUMP_RE = r"[A-Z][a-z]{2,}[0-9]{0,4}"
MIN_CAMEL_HUMPS = 2
TOKEN_WORD_MIN = 24
DIGIT_RE = r"[0-9]"

_non_alnum = re.compile(NON_ALNUM_RE)
_camel1 = re.compile(CAMEL1_RE)
_camel2 = re.compile(CAMEL2_RE)
_key_phrase = re.compile(KEY_PHRASE_RE)
_pem_stretch = re.compile(PEM_STRETCH_RE)
_vendor_shape = re.compile(VENDOR_SHAPE_RE)
_sk = re.compile(SK_RE)
_sk_strong = re.compile(SK_STRONG_RE)
_jwt = re.compile(JWT_RE)
_url_cred = re.compile(URL_CRED_RE)
_auth_header = re.compile(AUTH_HEADER_RE)
_fingerprint = re.compile(FINGERPRINT_RE)
_run = re.compile(RUN_RE)
_hex = re.compile(HEX_DIGEST_RE)
_long = re.compile(LONG_STRETCH_RE)
_word_upper = re.compile(WORD_UPPER_RE)
_word_lower = re.compile(WORD_LOWER_RE)
_has_lower = re.compile(HAS_LOWER_RE)
_sep = re.compile(SEP_RE)
_slash = re.compile(SLASH_RE)
_camel_hump = re.compile(CAMEL_HUMP_RE)
_digit = re.compile(DIGIT_RE)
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
    return (
        any(s in compact for s in SECRET_SUBSTRINGS)
        or any(t in SECRET_TOKENS for t in tokens)
        or bool(_key_phrase.search(norm))
    )


def _is_word(word: str) -> bool:
    return bool(_word_upper.match(word) or (_word_lower.match(word) and _has_lower.search(word)))


def _is_token(word: str) -> bool:
    """P2-D7 R9: TOKEN_WORD_MIN+ chars with a digit (hex, base36, a long number)."""
    return len(word) >= TOKEN_WORD_MIN and bool(_digit.search(word))


def _segment_ok(segment: str) -> tuple[bool, int]:
    """(every '[_-]+'-separated word is a word, number of words); '' parts (edge separators) fail."""
    words = _sep.split(segment)
    return all(_is_word(w) and not _is_token(w) for w in words), len(words)


def _is_camel_word(word: str) -> bool:
    """P2-D7: MIN_CAMEL_HUMPS+ CAMEL_HUMP_RE humps and nothing else (substitution, no nested quantifier)."""
    return len(_camel_hump.findall(word)) >= MIN_CAMEL_HUMPS and _camel_hump.sub("", word) == ""


def _path_segment_ok(segment: str) -> bool:
    return all((_is_word(w) or _is_camel_word(w)) and not _is_token(w) for w in _sep.split(segment))


def _is_ident(run: str) -> bool:
    if "/" in run or "+" in run:
        return False
    ok, n = _segment_ok(run)
    return ok and n >= 3


def _is_path(run: str) -> bool:
    core = run.strip("/")
    if "+" in run or "/" not in core:
        return False
    segments = _slash.split(core)
    return len(segments) >= 2 and all(_path_segment_ok(s) for s in segments)


def _exempt_run(run: str) -> bool:
    if len(run) > MAX_EXEMPT_RUN:
        return False
    if _hex.match(run):
        return True
    return not _long.search(run) and (_is_ident(run) or _is_path(run))


def _has_pem_header(value: str) -> bool:
    for m in _pem_stretch.finditer(value):
        stretch = m.group(0).lower()  # ASCII letters and spaces only
        i = stretch.find(PEM_BEGIN)
        if i >= 0 and stretch.find(PEM_KEY, i + len(PEM_BEGIN)) >= 0:
            return True
    return False


def is_secret_value(value: str | bytes | bytearray) -> bool:
    if isinstance(value, bytes | bytearray):
        value = bytes(value).decode("latin-1")
    if len(value) > MAX_VALUE_CHARS:
        return True
    if (
        _has_pem_header(value)
        or _vendor_shape.search(value)
        or any(_sk_strong.search(m.group(1)) for m in _sk.finditer(value))
        or _jwt.search(value)
        or _url_cred.search(value)
        or _auth_header.search(value)
    ):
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
