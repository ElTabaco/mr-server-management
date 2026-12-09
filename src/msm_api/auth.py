"""Bearer-token auth for /v1/* (plan 1.6): rw token = every method, ro token = GET/HEAD only.

Tokens are compared with hmac.compare_digest; a missing, malformed or unknown token is 401, the ro token on a
write is 403. Neither the header nor the token is ever logged or echoed.
"""

from __future__ import annotations

import hmac

from fastapi import HTTPException, Request

__all__ = ["READ_METHODS", "require_token", "role_of"]

READ_METHODS = frozenset({"GET", "HEAD"})


def role_of(header: str | None, rw_token: str, ro_token: str) -> str | None:
    """'rw', 'ro' or None for an Authorization header value."""
    scheme, _, token = (header or "").partition(" ")
    if scheme.lower() != "bearer" or not token:
        return None
    given = token.encode("utf-8", "surrogateescape")
    rw = hmac.compare_digest(given, rw_token.encode("utf-8"))
    ro = hmac.compare_digest(given, ro_token.encode("utf-8"))
    return "rw" if rw else "ro" if ro else None


def require_token(request: Request) -> str:
    """FastAPI dependency of every /v1 router (added by main, so no route can forget it)."""
    settings = request.app.state.settings
    role = role_of(request.headers.get("authorization"), settings.rw_token, settings.ro_token)
    if role is None:
        raise HTTPException(status_code=401, detail="unauthorized", headers={"WWW-Authenticate": "Bearer"})
    if role == "ro" and request.method not in READ_METHODS:
        raise HTTPException(status_code=403, detail="read-only token")
    request.state.role = role
    return role
