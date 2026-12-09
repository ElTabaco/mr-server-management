"""Prometheus metrics (plan 1.6): msm_http_requests_total{method,route,status}, msm_db_up, and - read from
the database at scrape time when it is reachable and migrated - msm_hosts{group}, msm_hosts_unlocked,
msm_last_backup_success_timestamp_seconds, msm_gaps_total. One registry per app (no global state)."""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable

import psycopg
from prometheus_client import CollectorRegistry, Counter, Gauge, generate_latest
from prometheus_client.core import GaugeMetricFamily

from msm_api.db import Database, DatabaseUnavailable

__all__ = ["CONTENT_TYPE", "Metrics"]

CONTENT_TYPE = "text/plain; version=0.0.4; charset=utf-8"
PING_SECONDS = 1.0
log = logging.getLogger("msm.metrics")

_QUERIES = {
    "hosts": "SELECT g.name, count(h.id) FROM host_group g LEFT JOIN host h ON h.group_id = g.id"
    " GROUP BY g.name",
    "unlocked": "SELECT count(*) FROM host_lock WHERE state = 'UNLOCKED'",
    "backup": "SELECT extract(epoch FROM max(finished_at)) FROM backup_run WHERE status = 'ok'",
    "gaps": "SELECT count(*) FROM reporting.gaps",
}


class _InventoryCollector:
    """B7:a8 - the query results are cached for `cache_seconds` (one refresh at a time), so a client polling
    the unauthenticated /metrics cannot hold the pool."""

    def __init__(self, database: Database, cache_seconds: float, clock: Callable[[], float]) -> None:
        self.db = database
        self.cache_seconds = cache_seconds
        self.clock = clock
        self._lock = threading.Lock()
        self._at = float("-inf")
        self._rows: dict | None = None

    def describe(self):
        return []

    def _query(self, conn, name: str) -> list | None:
        try:
            with conn.transaction():
                return conn.execute(_QUERIES[name]).fetchall()
        except psycopg.Error:
            log.warning("metrics query %s failed", name)
            return None

    def _fetch(self) -> dict | None:
        try:
            with self.db.connection() as conn:
                if conn.execute("SELECT to_regclass('public.host')").fetchone()[0] is None:
                    return None
                return {name: self._query(conn, name) for name in _QUERIES}
        except (DatabaseUnavailable, psycopg.Error):
            return None

    def collect(self):
        with self._lock:
            if self.clock() - self._at >= self.cache_seconds:
                self._rows, self._at = self._fetch(), self.clock()
            rows = self._rows
        if rows is None:
            return
        if rows["hosts"] is not None:
            fam = GaugeMetricFamily("msm_hosts", "Hosts per group", labels=["group"])
            for group, n in rows["hosts"]:
                fam.add_metric([group], n)
            yield fam
        if rows["unlocked"] is not None:
            yield GaugeMetricFamily("msm_hosts_unlocked", "UNLOCKED hosts", value=rows["unlocked"][0][0])
        if rows["backup"] is not None and rows["backup"][0][0] is not None:
            yield GaugeMetricFamily(
                "msm_last_backup_success_timestamp_seconds",
                "Finish time of the last successful dump",
                value=float(rows["backup"][0][0]),
            )
        if rows["gaps"] is not None:
            yield GaugeMetricFamily("msm_gaps_total", "Missing required facts", value=rows["gaps"][0][0])


class Metrics:
    def __init__(
        self, database: Database, *, cache_seconds: float = 10.0, clock: Callable[[], float] = time.monotonic
    ) -> None:
        self.db = database
        self._clock = clock
        self._ping: tuple[float, str | None] | None = None
        self.registry = CollectorRegistry(auto_describe=False)
        self.requests = Counter(
            "msm_http_requests",
            "HTTP requests by method, route template and status",
            ["method", "route", "status"],
            registry=self.registry,
        )
        self.db_up = Gauge("msm_db_up", "1 when the database answered the last check", registry=self.registry)
        self.registry.register(_InventoryCollector(database, cache_seconds, clock))

    def ping(self) -> str | None:
        """database.ping(); a SUCCESS is cached for PING_SECONDS (B8:a8n: /health and /metrics need no
        token). A failure is never cached, so recovery shows at once (the pool's back-off limits retries)."""
        now = self._clock()
        if self._ping is not None and now - self._ping[0] < PING_SECONDS:
            return self._ping[1]
        version = self.db.ping()
        self._ping = (now, version)
        return version

    def render(self) -> bytes:
        try:
            self.ping()
            self.db_up.set(1)
        except DatabaseUnavailable:
            self.db_up.set(0)
        return generate_latest(self.registry)
