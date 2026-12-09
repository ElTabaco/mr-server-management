"""FastAPI application (plan 1.6): /livez, /health, /metrics, /docs, /openapi.json without auth; every
`router` found in the routes package is included under /v1 with the bearer-token dependency.

No schema changes at start: the migrate entrypoint (an initContainer) owns the schema; /health reports the
highest applied version. Access log lines carry method, route, status, duration and request id - never
headers. Run: `python -m msm_api.main` (port 8080).
"""

from __future__ import annotations

import importlib
import logging
import pkgutil
import sys
import time
import uuid
from collections.abc import Mapping

from fastapi import APIRouter, Depends, FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse, Response

import msm_api
from msm_api import auth, config
from msm_api.db import Database, DatabaseUnavailable
from msm_api.gate import RequestGate
from msm_api.metrics import CONTENT_TYPE, Metrics

__all__ = ["create_app", "discover_routers", "main"]

PORT = 8080
V1 = "/v1"
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
log = logging.getLogger("msm.access")


def discover_routers(package: str) -> list[APIRouter]:
    """The `router` of every module in PACKAGE (sorted by module name); modules without one are skipped."""
    pkg = importlib.import_module(package)
    routers = []
    for info in sorted(pkgutil.iter_modules(pkg.__path__), key=lambda m: m.name):
        module = importlib.import_module(f"{package}.{info.name}")
        router = getattr(module, "router", None)
        if isinstance(router, APIRouter):
            routers.append(router)
    return routers


def _route_template(request: Request) -> str:
    """Route template for metric labels (never the concrete path: bounded cardinality, no values). Routers
    are included under V1 and their routes keep the router-relative path."""
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    if not path:
        return "unmatched"
    if request.url.path.startswith(V1 + "/") and not path.startswith(V1 + "/"):
        return V1 + path
    return path


def _method(request: Request) -> str:
    """Bounded method label (B7:a3): anything outside METHODS is OTHER."""
    return request.method if request.method in METHODS else "OTHER"


def create_app(
    settings: config.Settings, *, database: Database | None = None, routes_package: str = "msm_api.routes"
) -> FastAPI:
    database = database or Database(kwargs=settings.conninfo_kwargs())
    app = FastAPI(title="mr-server-management API", version=msm_api.__version__)
    app.state.settings = settings
    app.state.db = database
    app.state.metrics = metrics = Metrics(database)
    # B7:a1/a2 - added first, so the access middleware below wraps it (its 401/403/413 are logged + counted)
    app.add_middleware(RequestGate, settings=settings)

    @app.middleware("http")
    async def access(request: Request, call_next):
        request_id = uuid.uuid4().hex
        request.state.request_id = request_id
        started = time.perf_counter()
        status = 500
        try:
            response = await call_next(request)
            status = response.status_code
            response.headers["X-Request-ID"] = request_id
            return response
        finally:
            route = _route_template(request)
            method = _method(request)
            metrics.requests.labels(method, route, str(status)).inc()
            log.info(
                "%s %s %s %.1fms id=%s",
                method,
                route,
                status,
                (time.perf_counter() - started) * 1000,
                request_id,
            )

    @app.exception_handler(RequestValidationError)
    async def invalid_request(_request: Request, exc: RequestValidationError):
        """B7:a6 - path, kind and message only; never the input (FastAPI's default echoes it)."""
        issues = [
            {
                "path": ".".join(str(p) for p in e.get("loc", ())),
                "kind": e.get("type"),
                "reason": e.get("msg"),
            }
            for e in exc.errors()
        ]
        return JSONResponse({"error": "invalid-request", "issues": issues}, status_code=422)

    @app.exception_handler(DatabaseUnavailable)
    async def db_unavailable(_request: Request, _exc: DatabaseUnavailable):
        return JSONResponse({"error": "db-unavailable"}, status_code=503)

    @app.get("/livez", include_in_schema=False)
    def livez():
        return {"status": "ok"}

    @app.get("/health", include_in_schema=False)
    def health():
        try:
            version = metrics.ping()  # B8:a8n: a success is cached for a second
        except DatabaseUnavailable:
            metrics.db_up.set(0)
            return JSONResponse({"db": "down"}, status_code=503)
        metrics.db_up.set(1)
        return JSONResponse({"db": "ok", "migration": version}, status_code=200 if version else 503)

    @app.get("/metrics", include_in_schema=False)
    def prometheus():
        return Response(metrics.render(), media_type=CONTENT_TYPE)

    for router in discover_routers(routes_package):
        app.include_router(router, prefix=V1, dependencies=[Depends(auth.require_token)])
    return app


def main(env: Mapping[str, str] | None = None) -> int:
    try:
        settings = config.load(env)
    except config.ConfigError as exc:
        print(f"msm-api: configuration error: {exc}", file=sys.stderr, flush=True)
        return 2
    logging.basicConfig(
        level=settings.log_level.upper(), format="%(asctime)s %(levelname)s %(name)s %(message)s"
    )
    import uvicorn

    uvicorn.run(
        create_app(settings),
        host="0.0.0.0",  # noqa: S104 - container port, reached through the Service
        port=PORT,
        log_level=settings.log_level,
        access_log=False,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
