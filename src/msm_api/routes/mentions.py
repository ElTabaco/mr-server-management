"""GET /v1/mentions?term= (plan 1.6 Mentions; rw token only): every record naming the term (see
msm_api.mentions). Blank term -> 422; ro token -> 403. Read-only, one REPEATABLE READ snapshot."""

from __future__ import annotations

from fastapi import APIRouter, Query, Request
from fastapi.responses import JSONResponse

from msm_api import mentions

router = APIRouter(tags=["mentions"])


@router.get("/mentions", summary="Every record naming a host (name, aliases, IPs) or a term")
def get_mentions(request: Request, term: str = Query(..., max_length=253)):
    if getattr(request.state, "role", None) != "rw":
        return JSONResponse({"error": "rw-token-required"}, status_code=403)
    term = term.strip()
    if not term:
        issue = {"path": "term", "kind": "required", "reason": "must not be blank"}
        return JSONResponse({"error": "invalid-request", "issues": [issue]}, status_code=422)
    with request.app.state.db.connection() as conn:
        conn.execute("SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ")
        return mentions.find(conn, term)
