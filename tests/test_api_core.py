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
    c = make_client(migrated_dsn, routes_package="msm_dummy_routes")
    yield c
    c.app.state.db.close()
    sys.modules.pop("msm_dummy_routes", None)
    sys.modules.pop("msm_dummy_routes.ping", None)
    sys.modules.pop("msm_dummy_routes.helpers", None)


def test_a_routes_module_is_auto_included_under_v1(client):
    assert client.get("/v1/ping", headers=bearer(RO)).json() == {"pong": True}
    assert "/v1/ping" in client.get("/openapi.json").json()["paths"]


def test_the_real_routes_package_is_discovered():
    assert main.discover_routers("msm_api.routes") is not None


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
