"""T09: API core - config (env, plan 1.6), lazy DB pool with backoff (e10), /livez, /health, /metrics,
bearer-token auth (rw / ro), router auto-discovery. No migrations at API start; no admin password (a4)."""

import logging
import re
import sys
import uuid
from pathlib import Path

import factories as f
import psycopg
import pytest
from fastapi.testclient import TestClient
from psycopg import conninfo, sql

from msm_api import config, db, main

SRC = Path(__file__).resolve().parents[1] / "src" / "msm_api"
RW = "test-rw-token-" + "r" * 24
RO = "test-ro-token-" + "o" * 24
ENV = {
    "MSM_DB_HOST": "db.invalid",
    "MSM_DB_APP_PASSWORD": "app-db-password-for-tests",
    "MSM_API_RW_TOKEN": RW,
    "MSM_API_RO_TOKEN": RO,
}


def settings(**over) -> config.Settings:
    return config.load(ENV | over)


def make_client(dsn: str, routes_package: str = "msm_api.routes", **db_kw) -> TestClient:
    """TestClient of an app on DSN (used by the later API test modules too)."""
    database = db.Database(dsn, backoff_initial=0, **db_kw)
    app = main.create_app(settings(), database=database, routes_package=routes_package)
    return TestClient(app)


def bearer(token: str) -> dict:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def migrated_dsn(fresh_db):
    with f.migrated(fresh_db):
        pass
    return fresh_db


# ---------------------------------------------------------------- config


def test_config_reads_the_plan_env_with_defaults():
    s = settings()
    assert (s.db_host, s.db_port, s.db_name, s.db_user, s.log_level) == (
        "db.invalid",
        5432,
        "msm",
        "msm_app",
        "info",
    )
    assert RW not in repr(s) and RO not in repr(s) and "app-db-password" not in repr(s)


@pytest.mark.parametrize("var", ["MSM_API_RW_TOKEN", "MSM_API_RO_TOKEN"])
def test_config_rejects_short_or_missing_tokens_without_echoing_them(var):
    with pytest.raises(config.ConfigError) as exc:
        settings(**{var: "short-token-value"})
    assert "short-token-value" not in str(exc.value) and var in str(exc.value)
    env = dict(ENV)
    del env[var]
    with pytest.raises(config.ConfigError):
        config.load(env)


def test_config_rejects_equal_tokens_and_bad_port():
    with pytest.raises(config.ConfigError):
        settings(MSM_API_RO_TOKEN=RW)
    with pytest.raises(config.ConfigError):
        settings(MSM_DB_PORT="x")
    with pytest.raises(config.ConfigError):
        settings(MSM_DB_HOST="")


def test_main_exits_non_zero_on_a_bad_config(capsys):
    assert main.main(ENV | {"MSM_API_RW_TOKEN": "short-token-value"}) == 2
    out = capsys.readouterr()
    assert "short-token-value" not in out.out + out.err


def test_the_api_never_reads_the_admin_password():
    offenders = [
        p.name
        for p in SRC.rglob("*.py")
        if p.name != "migrate.py" and re.search(r"MSM_DB_ADMIN", p.read_text(encoding="utf-8"))
    ]
    assert offenders == []


def test_the_api_does_not_migrate_at_start():
    pattern = re.compile(r"msm_api\.migrate|from msm_api import .*\bmigrate\b|\bmigrate\.\w+\(|\bapply\(")
    for name in ("main.py", "db.py", "config.py", "auth.py", "metrics.py"):
        assert not pattern.search((SRC / name).read_text(encoding="utf-8")), name


# ---------------------------------------------------------------- livez / health


def test_livez_and_health_while_the_db_is_down_then_up(pg_server):
    late = f"msm_test_late_{uuid.uuid4().hex[:10]}"
    dsn = conninfo.make_conninfo(pg_server.admin_dsn, dbname=late)
    client = make_client(dsn)
    try:
        assert client.get("/livez").status_code == 200
        down = client.get("/health")
        assert down.status_code == 503 and down.json()["db"] == "down"
        assert "msm_db_up 0.0" in client.get("/metrics").text
        with psycopg.connect(pg_server.admin_dsn, autocommit=True) as admin:
            admin.execute(sql.SQL("CREATE DATABASE {} TEMPLATE template0").format(sql.Identifier(late)))
        with f.migrated(dsn):
            pass
        up = client.get("/health")
        assert up.status_code == 200 and up.json() == {"db": "ok", "migration": "0004"}
        assert "msm_db_up 1.0" in client.get("/metrics").text
    finally:
        client.app.state.db.close()
        pg_server.drop_db(dsn)


def test_health_is_503_on_an_unmigrated_db_and_creates_nothing(fresh_db):
    client = make_client(fresh_db)
    try:
        r = client.get("/health")
        assert r.status_code == 503 and r.json() == {"db": "ok", "migration": None}
    finally:
        client.app.state.db.close()
    with psycopg.connect(fresh_db) as conn:
        assert conn.execute("SELECT to_regclass('public.schema_migrations')").fetchone()[0] is None


def test_the_pool_backs_off_after_a_failure():
    now = [100.0]
    database = db.Database("host=127.0.0.1 port=1 dbname=x connect_timeout=1", clock=lambda: now[0])
    with pytest.raises(db.DatabaseUnavailable):
        database.ping()
    attempts = database.attempts
    with pytest.raises(db.DatabaseUnavailable, match="backing off"):
        database.ping()
    assert database.attempts == attempts
    now[0] += 60
    with pytest.raises(db.DatabaseUnavailable):
        database.ping()
    assert database.attempts == attempts + 1


# ---------------------------------------------------------------- auth


@pytest.fixture
def client(migrated_dsn, tmp_path, monkeypatch):
    """App with one extra routes package holding a GET and a POST endpoint."""
    pkg = tmp_path / "msm_dummy_routes"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("")
    (pkg / "ping.py").write_text(
        "from fastapi import APIRouter\n"
        "router = APIRouter()\n"
        "@router.get('/ping')\n"
        "def ping():\n"
        "    return {'pong': True}\n"
        "@router.post('/ping')\n"
        "def poke():\n"
        "    return {'poked': True}\n"
    )
    (pkg / "helpers.py").write_text("VALUE = 1\n")  # no router: ignored
    monkeypatch.syspath_prepend(str(tmp_path))
    c = make_client(migrated_dsn, routes_package="msm_dummy_routes", kwargs={"options": "-c role=msm_app"})
    yield c
    c.app.state.db.close()
    sys.modules.pop("msm_dummy_routes", None)
    sys.modules.pop("msm_dummy_routes.ping", None)
    sys.modules.pop("msm_dummy_routes.helpers", None)


def test_a_routes_module_is_auto_included_under_v1(client):
    assert client.get("/v1/ping", headers=bearer(RO)).json() == {"pong": True}
    assert "/v1/ping" in client.get("/openapi.json").json()["paths"]


def test_the_real_routes_package_is_discovered():
    paths = {r.path for router in main.discover_routers("msm_api.routes") for r in router.routes}
    assert {"/export", "/import/initial", "/import/diff", "/hosts", "/hosts/{name}"} <= paths


@pytest.mark.parametrize(
    "headers",
    [{}, bearer("x" * 40), {"Authorization": RW}, {"Authorization": f"Basic {RW}"}, bearer(RW + "x")],
    ids=["none", "unknown", "no-scheme", "basic", "longer"],
)
def test_missing_or_unknown_tokens_get_401(client, headers):
    r = client.get("/v1/ping", headers=headers)
    assert r.status_code == 401
    assert r.headers.get("www-authenticate") == "Bearer"


def test_ro_token_may_read_but_not_write_rw_may_both(client):
    assert client.get("/v1/ping", headers=bearer(RO)).status_code == 200
    assert client.post("/v1/ping", headers=bearer(RO)).status_code == 403
    assert client.get("/v1/ping", headers=bearer(RW)).status_code == 200
    assert client.post("/v1/ping", headers=bearer(RW)).json() == {"poked": True}


def test_unauthenticated_endpoints_need_no_token(client):
    for path in ("/livez", "/health", "/metrics", "/openapi.json", "/docs"):
        assert client.get(path).status_code == 200, path


def test_logs_never_contain_a_token(client, caplog, capsys):
    caplog.set_level(logging.DEBUG)
    client.get("/v1/ping", headers=bearer(RW))
    client.post("/v1/ping", headers=bearer(RO))
    client.get("/v1/ping", headers=bearer("y" * 40 + RW))
    out = capsys.readouterr()
    text = caplog.text + out.out + out.err
    assert "/v1/ping" in caplog.text  # access log written
    assert RW not in text and RO not in text


def test_request_counter_and_request_id(client):
    r = client.get("/v1/ping", headers=bearer(RO))
    assert re.fullmatch(r"[0-9a-f]{32}", r.headers["x-request-id"])
    metrics = client.get("/metrics").text
    assert 'msm_http_requests_total{method="GET",route="/v1/ping",status="200"} 1.0' in metrics
    for sample in ("msm_db_up 1.0", "msm_hosts_unlocked 0.0", "msm_gaps_total 0.0"):
        assert sample in metrics


# ---------------------------------------------------------------- B7 rework: gate (a1/a2), labels (a3),
# metrics as msm_app (m1), error bodies (a6)

APP_ROLE = {"kwargs": {"options": "-c role=msm_app"}}


@pytest.fixture
def real_client(migrated_dsn):
    c = make_client(migrated_dsn, **APP_ROLE)
    yield c
    c.app.state.db.close()


def test_config_has_a_documented_body_cap_default_and_override():
    assert settings().max_body_bytes == config.DEFAULT_MAX_BODY_BYTES == 8 * 1024 * 1024
    assert settings(MSM_API_MAX_BODY_BYTES="1024").max_body_bytes == 1024
    for bad in ("0", "-1", "x"):
        with pytest.raises(config.ConfigError):
            settings(MSM_API_MAX_BODY_BYTES=bad)
    readme = (SRC.parents[1] / "README.md").read_text(encoding="utf-8")
    assert "MSM_API_MAX_BODY_BYTES" in readme and "8388608" in readme


@pytest.mark.parametrize("path", ["/v1/import/initial", "/v1/import/diff", "/v1/hosts", "/v1/hosts/x"])
def test_a_write_without_token_is_401_even_with_a_malformed_body(real_client, path):
    method = "PUT" if path == "/v1/hosts/x" else "POST"
    r = real_client.request(method, path, content=b"{not json", headers={"content-type": "application/json"})
    assert r.status_code == 401 and r.headers.get("www-authenticate") == "Bearer"


def test_the_ro_token_on_a_write_is_403_before_the_body_is_parsed(real_client):
    r = real_client.post("/v1/import/initial", content=b"{not json", headers=bearer(RO))
    assert r.status_code == 403


def _gate_app(**over):
    app = main.create_app(settings(MSM_API_MAX_BODY_BYTES="1024", **over), database=db.Database("host=x"))
    return app


async def _run(app, method, path, headers, chunks):
    """Drive the ASGI app directly; returns (status, number of body chunks the app pulled)."""
    pulled = [0]
    sent = []
    queue = list(chunks)

    async def receive():
        pulled[0] += 1
        if queue:
            body = queue.pop(0)
            return {"type": "http.request", "body": body, "more_body": bool(queue)}
        return {"type": "http.disconnect"}

    async def send(message):
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": method,
        "path": path,
        "raw_path": path.encode(),
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode("latin-1")) for k, v in headers.items()],
        "client": ("127.0.0.1", 1),
        "server": ("test", 80),
        "scheme": "http",
        "root_path": "",
    }
    await app(scope, receive, send)
    start = next(m for m in sent if m["type"] == "http.response.start")
    return start["status"], pulled[0]


def test_an_unauthenticated_large_body_is_401_without_reading_it():
    import asyncio

    app = _gate_app()
    chunks = [b"x" * 1000] * 50
    status, pulled = asyncio.run(_run(app, "POST", "/v1/import/initial", {"content-length": "50000"}, chunks))
    assert (status, pulled) == (401, 0)
    status, pulled = asyncio.run(_run(app, "POST", "/v1/import/initial", {}, list(chunks)))
    assert (status, pulled) == (401, 0)


def test_a_body_over_the_cap_is_413_reading_at_most_the_cap():
    import asyncio

    app = _gate_app()
    auth = bearer(RW)
    chunks = [b"x" * 600] * 50
    status, pulled = asyncio.run(
        _run(app, "POST", "/v1/import/initial", auth | {"content-length": "30000"}, chunks)
    )
    assert (status, pulled) == (413, 0)
    status, pulled = asyncio.run(_run(app, "POST", "/v1/import/initial", dict(auth), list(chunks)))  # chunked
    assert status == 413 and pulled == 2  # 1200 bytes > 1024: stops after the second chunk


def test_a_body_under_the_cap_reaches_the_route(real_client):
    r = real_client.post("/v1/import/diff", json={"format": "msm-snapshot/2"}, headers=bearer(RW))
    assert r.status_code == 422 and r.json()["error"] == "invalid-snapshot"


def test_an_invented_method_is_counted_as_other(real_client):
    real_client.request("FOOBAR", "/livez")
    real_client.request("BREW", "/v1/hosts", headers=bearer(RW))
    text = real_client.get("/metrics").text
    assert 'method="FOOBAR"' not in text and 'method="BREW"' not in text
    assert 'method="OTHER"' in text


def test_metrics_as_msm_app_include_gaps_and_log_no_warning(real_client, caplog):
    caplog.set_level(logging.WARNING)
    text = real_client.get("/metrics").text
    for sample in ("msm_db_up 1.0", "msm_hosts_unlocked 0.0", "msm_gaps_total 0.0"):
        assert sample in text
    assert "metrics query" not in caplog.text


def test_metrics_cache_the_inventory_queries():
    calls = []

    class FakeDb:
        def ping(self):
            return "0004"

        def connection(self):
            calls.append(1)
            raise db.DatabaseUnavailable("x")

    now = [0.0]
    from msm_api.metrics import Metrics

    m = Metrics(FakeDb(), cache_seconds=10, clock=lambda: now[0])
    m.render()
    m.render()
    assert len(calls) == 1
    now[0] += 11
    m.render()
    assert len(calls) == 2


def test_metrics_cache_a_successful_ping_for_a_second():
    """B8:a8n - an unauthenticated poller does not take a pool connection per request."""
    pings = []

    class FakeDb:
        def ping(self):
            pings.append(1)
            return "0004"

        def connection(self):
            raise db.DatabaseUnavailable("x")

    now = [0.0]
    from msm_api.metrics import Metrics

    m = Metrics(FakeDb(), cache_seconds=10, clock=lambda: now[0])
    m.render()
    m.render()
    assert m.ping() == "0004" and len(pings) == 1
    now[0] += 1.5
    m.render()
    assert len(pings) == 2


def test_both_length_and_chunked_framing_still_enforce_the_cap():
    """B8:g1 - Content-Length under the cap + Transfer-Encoding: chunked must not bypass the body cap."""
    import asyncio

    app = _gate_app()
    headers = bearer(RW) | {"content-length": "5", "transfer-encoding": "chunked"}
    status, pulled = asyncio.run(_run(app, "POST", "/v1/import/initial", headers, [b"x" * 600] * 50))
    assert status in (400, 413) and pulled <= 2


def test_a_non_ascii_digit_length_is_400_and_bodies_outside_v1_are_not_buffered():
    """B8:g2 - str.isdigit() accepts superscripts; /metrics etc. never read a body."""
    import asyncio

    app = _gate_app()
    status, pulled = asyncio.run(_run(app, "POST", "/metrics", {"content-length": "\u00b2"}, [b"x"]))
    assert (status, pulled) == (400, 0)
    status, pulled = asyncio.run(_run(app, "POST", "/metrics", {}, [b"x" * 600] * 50))
    assert status == 405 and pulled == 0


def test_request_validation_errors_never_echo_the_input(real_client):
    marker = "echo-marker-value-123"
    r = real_client.post("/v1/import/initial", json=[marker], headers=bearer(RW))
    assert r.status_code == 422
    assert marker not in r.text and "input" not in r.json()
    r = real_client.post("/v1/import/initial?replace=" + marker, json={}, headers=bearer(RW))
    assert r.status_code == 422 and marker not in r.text
