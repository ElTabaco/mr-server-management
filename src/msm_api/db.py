"""Lazy PostgreSQL connection pool with backoff (plan 1.6, e10).

The pool is created on first use, not at import or app start, so the API process starts (and /livez answers)
while the database is still down. A failed open closes the pool and blocks new attempts for a backoff delay
(doubling from `backoff_initial` up to `backoff_max` seconds); the next request after the delay retries.
No migrations here: the migrate entrypoint owns the schema.
"""

from __future__ import annotations

import threading
import time
from collections.abc import Callable, Iterator
from contextlib import contextmanager

import psycopg
from psycopg_pool import ConnectionPool, PoolTimeout

__all__ = ["Database", "DatabaseUnavailable"]


class DatabaseUnavailable(RuntimeError):
    """The database cannot be reached now (message never contains connection details)."""


class Database:
    def __init__(
        self,
        conninfo: str = "",
        *,
        kwargs: dict | None = None,
        min_size: int = 1,
        max_size: int = 5,
        connect_timeout: float = 3.0,
        backoff_initial: float = 1.0,
        backoff_max: float = 30.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self._conninfo = conninfo
        self._kwargs = dict(kwargs or {})
        self._min, self._max = min_size, max_size
        self._timeout = connect_timeout
        self._initial, self._max_delay = backoff_initial, backoff_max
        self._delay = backoff_initial
        self._clock = clock
        self._retry_at = float("-inf")
        self._pool: ConnectionPool | None = None
        self._lock = threading.Lock()
        self.attempts = 0

    def __repr__(self) -> str:
        return f"Database(open={self._pool is not None})"

    def _fail(self) -> None:
        self._retry_at = self._clock() + self._delay
        self._delay = min(self._max_delay, max(self._delay * 2, 0.5)) if self._initial else 0.0

    def _ensure_pool(self) -> ConnectionPool:
        with self._lock:
            if self._pool is not None:
                return self._pool
            if self._clock() < self._retry_at:
                raise DatabaseUnavailable("database unavailable (backing off)")
            self.attempts += 1
            kwargs = {
                "connect_timeout": max(1, int(self._timeout)),
                "application_name": "msm-api",
            } | self._kwargs
            try:  # one direct attempt first: a refused or unknown database fails at once, not after a timeout
                psycopg.connect(self._conninfo, **kwargs).close()
            except psycopg.Error:
                self._fail()
                raise DatabaseUnavailable("database unavailable") from None
            pool = ConnectionPool(
                self._conninfo,
                kwargs=kwargs,
                min_size=self._min,
                max_size=self._max,
                open=False,
                name="msm-api",
                check=ConnectionPool.check_connection,
                timeout=self._timeout,
            )
            try:
                pool.open(wait=True, timeout=self._timeout)
            except (PoolTimeout, psycopg.Error):
                pool.close(timeout=0)
                self._fail()
                raise DatabaseUnavailable("database unavailable") from None
            self._pool, self._delay = pool, self._initial
            return pool

    @contextmanager
    def connection(self) -> Iterator[psycopg.Connection]:
        """A pooled connection (one transaction: committed on success, rolled back on an exception)."""
        pool = self._ensure_pool()
        try:
            conn = pool.getconn(timeout=self._timeout)
        except PoolTimeout:
            raise DatabaseUnavailable("database unavailable") from None
        try:
            with conn.transaction():
                yield conn
        finally:
            pool.putconn(conn)

    def ping(self) -> str | None:
        """Highest applied migration version, or None when the schema is not migrated; DatabaseUnavailable
        when the database cannot be reached."""
        try:
            with self.connection() as conn:
                regclass = conn.execute("SELECT to_regclass('public.schema_migrations')").fetchone()[0]
                if regclass is None:
                    return None
                return conn.execute("SELECT max(version) FROM public.schema_migrations").fetchone()[0]
        except psycopg.OperationalError:
            raise DatabaseUnavailable("database unavailable") from None

    def close(self) -> None:
        with self._lock:
            if self._pool is not None:
                self._pool.close()
                self._pool = None
