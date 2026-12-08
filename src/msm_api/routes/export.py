"""GET /v1/export (plan 1.6): the whole inventory as an msm-snapshot/2 document (ro and rw tokens)."""

from __future__ import annotations

from fastapi import APIRouter, Request

from msm_api import snapshot_io

router = APIRouter(tags=["snapshot"])


@router.get("/export", summary="Export the inventory as an msm-snapshot/2 document")
def export(request: Request) -> dict:
    with request.app.state.db.connection() as conn:
        conn.execute("SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ")
        return snapshot_io.export(conn)
