"""Request gate (B7:a1, B7:a2): a pure ASGI middleware that runs BEFORE any body byte is read.

1. /v1 and /v1/*: the bearer token is checked from the headers alone (auth.role_of): missing/unknown -> 401
   with WWW-Authenticate: Bearer, the ro token on a write -> 403. The router dependency (auth.require_token)
   stays as a second line.
2. Every request: a Content-Length above `max_body_bytes` -> 413 without reading; a Content-Length that is not
   an ASCII number -> 400. A /v1 write without Content-Length or with Transfer-Encoding (also next to a
   Content-Length, B8:g1) is read up to max_body_bytes + 1 bytes and -> 413 once it is larger, else it is
   replayed to the application unchanged. Other paths are never buffered (B8:g2).
"""

from __future__ import annotations

import json

from msm_api import auth

__all__ = ["RequestGate"]


def _is_v1(path: str) -> bool:
    return path == "/v1" or path.startswith("/v1/")


async def _answer(send, status: int, body: dict, headers: tuple = ()) -> None:
    data = json.dumps(body).encode("utf-8")
    await send(
        {
            "type": "http.response.start",
            "status": status,
            "headers": [
                (b"content-type", b"application/json"),
                (b"content-length", str(len(data)).encode()),
                *headers,
            ],
        }
    )
    await send({"type": "http.response.body", "body": data})


class RequestGate:
    def __init__(self, app, settings) -> None:
        self.app = app
        self.settings = settings

    async def __call__(self, scope, receive, send):
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return
        headers = {}
        for k, v in scope.get("headers") or ():
            headers.setdefault(k.decode("latin-1").lower(), v.decode("latin-1"))
        if _is_v1(scope.get("path", "")):
            s = self.settings
            role = auth.role_of(headers.get("authorization"), s.rw_token, s.ro_token)
            if role is None:
                await _answer(send, 401, {"detail": "unauthorized"}, ((b"www-authenticate", b"Bearer"),))
                return
            if role == "ro" and scope.get("method") not in auth.READ_METHODS:
                await _answer(send, 403, {"detail": "read-only token"})
                return
        cap = self.settings.max_body_bytes
        length = headers.get("content-length")
        if length is not None and "transfer-encoding" not in headers:
            if not (length.strip().isascii() and length.strip().isdigit()):  # B8:g2: no superscript digits
                await _answer(send, 400, {"error": "bad-content-length"})
                return
            if int(length) > cap:
                await _answer(send, 413, {"error": "body-too-large", "max_bytes": cap})
                return
            await self.app(scope, receive, send)
            return
        # No Content-Length, or Transfer-Encoding next to one (it wins, B8:g1): count every byte. Only /v1
        # routes read a body (B8:g2): other paths are passed through unread. DELETE is counted too: DELETE
        # /v1/exceptions/{id} reads an authorization body (B9-D1).
        if not _is_v1(scope.get("path", "")) or scope.get("method") in ("GET", "HEAD", "OPTIONS"):
            await self.app(scope, receive, send)
            return
        chunks, size, more = [], 0, True
        while more:
            message = await receive()
            if message["type"] != "http.request":
                await self.app(scope, receive, send)  # a disconnect: let the application see it
                return
            chunk = message.get("body", b"")
            size += len(chunk)
            if size > cap:
                await _answer(send, 413, {"error": "body-too-large", "max_bytes": cap})
                return
            chunks.append(chunk)
            more = message.get("more_body", False)
        replay = [{"type": "http.request", "body": b"".join(chunks), "more_body": False}]

        async def replayed():
            return replay.pop() if replay else await receive()

        await self.app(scope, replayed, send)
