"""API client of the CLI (plan 1.8, e11). Stdlib only (urllib).

Client(url, token, timeout=5): JSON requests to <url>/v1<path> with `Authorization: Bearer <token>`. No proxy
(the token never travels through one) and no redirects (a 3xx is an ApiError, so the token is never re-sent to
another place). Connection refused / DNS / timeout -> Offline. HTTP >= 400 -> ApiError(status, error) where
error is the answer's `error` / `detail` string (never the request, never the token). A request that cannot
be built or sent (ValueError / http.client.HTTPException, e.g. a header value with a control character) ->
ApiError(0, ...) naming only the exception type, with no chained exception (B11:c1).
"""

from __future__ import annotations

import http.client
import json
import urllib.error
import urllib.parse
import urllib.request

__all__ = ["TIMEOUT", "ApiError", "Client", "Offline"]

TIMEOUT = 5.0


MAX_RESPONSE = 64 * 1024 * 1024  # B11:c4: an answer is read up to this size, larger -> ApiError
MAX_ERROR = 64 * 1024
READ_METHODS = frozenset({"GET", "HEAD"})
GATEWAY_DOWN = frozenset({502, 503, 504})  # reads only: a write (lock writes included) stays an ApiError


class Offline(Exception):  # noqa: N818 - the state, as the plan names it
    """The API cannot be reached (connection refused, DNS, timeout)."""


class ApiError(Exception):
    def __init__(self, status: int, error: str, body: object = None) -> None:
        super().__init__(f"HTTP {status} {error}".strip())
        self.status, self.error, self.body = status, error, body


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: ARG002, PLR0913
        return None


def _opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())


def _error_text(body: object) -> str:
    if isinstance(body, dict):
        for key in ("error", "detail"):
            if isinstance(body.get(key), str):
                return body[key][:200]
    return ""


class Client:
    def __init__(self, url: str, token: str, timeout: float = TIMEOUT) -> None:
        self._url, self._token, self.timeout = url.rstrip("/"), token, timeout
        self._open = _opener().open

    def __repr__(self) -> str:  # never show the token
        return f"Client({self._url!r})"

    def request(
        self,
        method: str,
        path: str,
        body: object = None,
        query: dict | None = None,
        headers: dict[str, str] | None = None,
    ) -> object:
        url = f"{self._url}/v1{path}"
        if query:
            url += "?" + urllib.parse.urlencode(query)
        data = None if body is None else json.dumps(body).encode("utf-8")
        req = urllib.request.Request(url, data=data, method=method)  # noqa: S310 - scheme checked in config
        req.add_header("Authorization", f"Bearer {self._token}")
        req.add_header("Accept", "application/json")
        for key, value in (headers or {}).items():  # T35: If-Match of PUT /v1/llm/{name}
            if key.lower() != "authorization":
                req.add_header(key, value)
        if data is not None:
            req.add_header("Content-Type", "application/json")
        try:
            with self._open(req, timeout=self.timeout) as resp:
                raw = resp.read(MAX_RESPONSE + 1)
        except urllib.error.HTTPError as exc:
            if method in READ_METHODS and exc.code in GATEWAY_DOWN:
                raise Offline(
                    f"HTTP {exc.code}"
                ) from None  # B11:c4: API up, backend down -> reads use the cache
            try:
                parsed = json.loads(exc.read(MAX_ERROR) or b"null")
            except ValueError:
                parsed = None
            raise ApiError(exc.code, _error_text(parsed), parsed) from None
        except (urllib.error.URLError, ConnectionError, TimeoutError) as exc:
            raise Offline(type(exc).__name__) from None
        except (ValueError, http.client.HTTPException) as exc:
            # B11:c1: http.client quotes the whole header (the token) in a ValueError - drop the text
            raise ApiError(0, f"the request could not be sent ({type(exc).__name__})") from None
        if len(raw) > MAX_RESPONSE:
            raise ApiError(200, f"the answer is too large (> {MAX_RESPONSE} bytes)")
        try:
            return json.loads(raw) if raw else None
        except ValueError:
            raise ApiError(200, "the answer is not JSON") from None

    def get(self, path: str, query: dict | None = None) -> object:
        return self.request("GET", path, query=query)
