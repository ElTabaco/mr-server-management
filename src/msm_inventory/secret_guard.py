"""Secret guard (plan 1.2, D7, e13). Stdlib only. Same rules as the DB trigger msm_reject_secrets (0003).

Rejected:
- mapping keys (case-insensitive) `^(password|passwd|secret|private_key|token|apikey|api_key)$` or ending in
  `_(password|passwd|secret|token|apikey|api_key)` - whatever the value (fail closed);
- string values containing `BEGIN [A-Z ]*PRIVATE KEY` or fully matching `^[A-Za-z0-9+/]{40,}={0,2}$`,
  EXCEPT pure lowercase hex of length 40 or 64 (git SHA-1, sha256) and absolute paths (`^/`).
Messages carry the JSON path only, never the value.
"""

from __future__ import annotations

import re

__all__ = ["SecretRejected", "check", "is_secret_key", "is_secret_value"]

SECRET_KEY_RE = re.compile(
    r"(password|passwd|secret|private_key|token|apikey|api_key)|.*_(password|passwd|secret|token|apikey|api_key)",
    re.IGNORECASE,
)
PRIVATE_KEY_RE = re.compile(r"BEGIN [A-Z ]*PRIVATE KEY")
BASE64ISH_RE = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")
HEX_DIGEST_RE = re.compile(r"[0-9a-f]{40}|[0-9a-f]{64}")


class SecretRejected(ValueError):
    def __init__(self, path: str):
        super().__init__(f"secret-shaped value refused at {path}")
        self.path = path


def is_secret_key(key: str) -> bool:
    return SECRET_KEY_RE.fullmatch(key) is not None


def is_secret_value(value: str) -> bool:
    if PRIVATE_KEY_RE.search(value):
        return True
    if not BASE64ISH_RE.fullmatch(value):
        return False
    return not (HEX_DIGEST_RE.fullmatch(value) or value.startswith("/"))


def check(obj: object, path: str = "$") -> None:
    """Walk dicts/lists; raise SecretRejected(path) at the first secret-named key or secret-shaped string."""
    if isinstance(obj, dict):
        for key, value in obj.items():
            sub = f"{path}.{key}"
            if isinstance(key, str) and is_secret_key(key):
                raise SecretRejected(sub)
            check(value, sub)
    elif isinstance(obj, list | tuple):
        for i, value in enumerate(obj):
            check(value, f"{path}[{i}]")
    elif isinstance(obj, str) and is_secret_value(obj):
        raise SecretRejected(path)
