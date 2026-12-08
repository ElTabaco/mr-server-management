"""POST /v1/import/initial and POST /v1/import/diff (plan 1.6 Import, A1, c2-e4; rw token).

Both validate the body as an msm-snapshot/2 document first (snapshot.validate incl. secret_guard): any issue
-> 422 {"error": "invalid-snapshot", "issues": [{path, kind, reason}]} before the database is touched; issue
reasons never contain a value.
- initial: only into an empty inventory (host, host_lock, lock_audit) else 409 not-empty; ?replace=true first
  deletes every inventory row in the same transaction and is refused (409 switched) once migration.switched is
  true. A database constraint violation -> 422 db-constraint (rule/constraint name only), nothing written.
- diff: read-only transaction; {"drift": [{path, change}]} from the database export to the snapshot.
"""

from __future__ import annotations

import psycopg
from fastapi import APIRouter, Body, Request
from fastapi.responses import JSONResponse

from msm_api import snapshot_io
from msm_inventory import snapshot

router = APIRouter(tags=["import"])


def _checked(body: object) -> dict | JSONResponse:
    try:
        doc = snapshot.normalize(body) if isinstance(body, dict) else None
    except (TypeError, AttributeError, ValueError):
        doc = None
    if doc is None:
        issues = [{"path": "$", "kind": "structure", "reason": "a snapshot must be an object"}]
    else:
        issues = [i._asdict() for i in snapshot.validate(doc)]
    if issues:
        return JSONResponse({"error": "invalid-snapshot", "issues": issues}, status_code=422)
    return doc


@router.post("/import/initial", summary="One-time initial import of an msm-snapshot/2 document")
def import_initial(request: Request, body: dict = Body(...), replace: bool = False):  # noqa: B008
    doc = _checked(body)
    if isinstance(doc, JSONResponse):
        return doc
    try:
        with request.app.state.db.connection() as conn:
            counts = snapshot_io.import_initial(conn, doc, replace=replace)
    except snapshot_io.ImportRefused as exc:
        return JSONResponse(exc.body, status_code=exc.status)
    except (psycopg.errors.IntegrityError, psycopg.errors.DataError, psycopg.errors.RaiseException) as exc:
        diag = exc.diag
        return JSONResponse(
            {"error": "db-constraint", "constraint": diag.constraint_name, "message": diag.message_primary},
            status_code=422,
        )
    return {"imported": counts, "replaced": replace}


@router.post("/import/diff", summary="Drift between the database and an msm-snapshot/2 document (read-only)")
def import_diff(request: Request, body: dict = Body(...)):  # noqa: B008
    doc = _checked(body)
    if isinstance(doc, JSONResponse):
        return doc
    with request.app.state.db.connection() as conn:
        conn.execute("SET TRANSACTION READ ONLY, ISOLATION LEVEL REPEATABLE READ")
        current = snapshot_io.export(conn)
    return {"drift": snapshot_io.diff(current, doc)}
