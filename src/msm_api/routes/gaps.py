"""GET /v1/gaps[?host=NAME] (plan 1.6, 1.9; T36): the gap report of msm_inventory.gaps over the export
(ro and rw tokens). {"gaps": [{host, entity_type, gap, fact}], "count": n}; an unknown host -> 404.
`inventory gaps` computes the same list from the same export, so API and CLI agree.
"""

from __future__ import annotations

from fastapi import APIRouter, Request
from fastapi.responses import JSONResponse

from msm_api import snapshot_io
from msm_inventory import gaps as gap_report

router = APIRouter(tags=["snapshot"])


@router.get("/gaps", summary="Gap report: missing required facts and values without a source")
def get_gaps(request: Request, host: str | None = None):
    with request.app.state.db.connection() as conn:
        conn.execute("SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ")
        doc = snapshot_io.export(conn)
    if host is not None and host not in {h["name"] for h in doc["hosts"]}:
        return JSONResponse({"error": "host-not-found"}, status_code=404)
    found = gap_report.compute(doc, host)
    return {"gaps": found, "count": len(found)}
