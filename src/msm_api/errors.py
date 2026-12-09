"""Stable JSON answers for database errors (B7:i1, B7:e1, B7:a6). Bodies name the SQLSTATE, the constraint
and - only for messages written by this project's migrations (RAISE in a plpgsql function, CHECK/unique/FK
texts of PostgreSQL that carry no row data) - the primary message; never the message of a data error (it
quotes the input) and never DETAIL (it quotes row values).
"""

from __future__ import annotations

import psycopg
from fastapi.responses import JSONResponse

__all__ = ["db_error"]


def db_error(exc: psycopg.Error) -> JSONResponse:
    """409 switched (SQLSTATE 55000), 409 conflict (unique), 422 db-constraint (integrity, data, raise);
    any other database error is re-raised (500, rolled back)."""
    state = getattr(exc, "sqlstate", None) or ""
    diag = exc.diag
    if state == "55000":
        return JSONResponse({"error": "switched", "sqlstate": state}, status_code=409)
    if isinstance(exc, psycopg.errors.DataError):
        body = {"error": "db-constraint", "sqlstate": state, "constraint": diag.constraint_name}
        return JSONResponse(body, status_code=422)
    if isinstance(exc, psycopg.errors.IntegrityError | psycopg.errors.RaiseException):
        body = {
            "error": "db-constraint",
            "sqlstate": state,
            "constraint": diag.constraint_name,
            "message": diag.message_primary,
        }
        return JSONResponse(body, status_code=409 if state == "23505" else 422)
    raise exc
