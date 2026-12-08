"""Migration runner (plan 1.2 roles, 1.6 migrate entrypoint; a4, e10, a8).

apply(conn, migrations_dir, role_passwords): under the session advisory lock 4242 (concurrent
appliers serialise), verify the checksum of every applied file first (mismatch or missing file -> refuse,
nothing runs), then apply each new `NNNN_name.sql` in version order in its OWN transaction together with its
schema_migrations row (a failing file is fully rolled back).
Role passwords become SCRAM-SHA-256 verifiers computed here
(pbkdf2_hmac, 4096 iterations, random salt): only the verifier is sent, never the plaintext.

`python -m msm_api.migrate` env: MSM_DB_HOST, MSM_DB_PORT (5432), MSM_DB_NAME (msm), MSM_DB_ADMIN_USER,
MSM_DB_ADMIN_PASSWORD, MSM_MIGRATIONS_DIR, optional MSM_DB_{APP,GRAFANA,BACKUP}_PASSWORD,
MSM_MIGRATE_WAIT_SECONDS (300; DB retry with 5 s backoff). Exit 0 ok, 1 failure, 2 configuration.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import re
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path

import psycopg
from psycopg import sql

__all__ = [
    "ADVISORY_LOCK",
    "ROLE_PASSWORD_ENV",
    "MigrationError",
    "apply",
    "main",
    "scram_verifier",
    "wait_for_db",
]

ADVISORY_LOCK = 4242
SCRAM_ITERATIONS = 4096
BACKOFF_SECONDS = 5.0
DEFAULT_WAIT_SECONDS = 300
FILE_RE = re.compile(r"(\d{4})_[a-z0-9_]+\.sql")
ROLE_PASSWORD_ENV = {
    "msm_app": "MSM_DB_APP_PASSWORD",
    "msm_grafana": "MSM_DB_GRAFANA_PASSWORD",
    "msm_backup": "MSM_DB_BACKUP_PASSWORD",
}
_PRINTABLE_ASCII = re.compile(r"[\x21-\x7e]+")


class MigrationError(RuntimeError):
    """Refused or failed migration run. Messages never contain passwords."""


def scram_verifier(password: str, *, salt: bytes | None = None, iterations: int = SCRAM_ITERATIONS) -> str:
    """PostgreSQL SCRAM-SHA-256 verifier. Printable-ASCII passwords only (SASLprep is then the identity)."""
    if not isinstance(password, str) or not _PRINTABLE_ASCII.fullmatch(password):
        raise MigrationError("role password must be non-empty printable ASCII without spaces")
    salt = os.urandom(16) if salt is None else salt
    salted = hashlib.pbkdf2_hmac("sha256", password.encode("ascii"), salt, iterations)
    client_key = hmac.new(salted, b"Client Key", "sha256").digest()
    stored_key = hashlib.sha256(client_key).digest()
    server_key = hmac.new(salted, b"Server Key", "sha256").digest()

    def b64(b: bytes) -> str:
        return base64.b64encode(b).decode("ascii")

    return f"SCRAM-SHA-256${iterations}:{b64(salt)}${b64(stored_key)}:{b64(server_key)}"


def _discover(migrations_dir: str | os.PathLike) -> list[tuple[str, Path]]:
    directory = Path(migrations_dir)
    if not directory.is_dir():
        raise MigrationError("migrations dir does not exist")
    found: dict[str, Path] = {}
    for path in sorted(directory.iterdir()):
        if not path.name.endswith(".sql"):
            continue
        m = FILE_RE.fullmatch(path.name)
        if not m:
            raise MigrationError(f"bad migration file name: {path.name} (want NNNN_lower_name.sql)")
        if m.group(1) in found:
            raise MigrationError(f"duplicate migration version {m.group(1)}")
        found[m.group(1)] = path
    return sorted(found.items())


def _checksum(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def apply(conn, migrations_dir, role_passwords: Mapping[str, str] | None = None) -> list[str]:
    """Apply pending migrations and set role passwords. Returns the versions applied by THIS call."""
    if not conn.autocommit:
        raise MigrationError("apply() needs an autocommit connection (one transaction per file)")
    files = _discover(migrations_dir)
    unknown = sorted(set(role_passwords or {}) - set(ROLE_PASSWORD_ENV))
    if unknown:
        raise MigrationError(f"unknown role(s) for a password: {', '.join(unknown)}")
    verifiers = {role: scram_verifier(pw) for role, pw in (role_passwords or {}).items()}

    conn.execute("SELECT pg_advisory_lock(%s)", (ADVISORY_LOCK,))
    try:
        conn.execute(
            "CREATE TABLE IF NOT EXISTS schema_migrations (version text PRIMARY KEY,"
            " checksum text NOT NULL, applied_at timestamptz NOT NULL DEFAULT now())"
        )
        applied = dict(conn.execute("SELECT version, checksum FROM schema_migrations").fetchall())
        on_disk = dict(files)
        for version, checksum in sorted(applied.items()):
            if version not in on_disk:
                raise MigrationError(f"applied migration {version} is missing on disk")
            if _checksum(on_disk[version]) != checksum:
                raise MigrationError(
                    f"checksum mismatch: {version} ({on_disk[version].name}) changed after apply"
                )
        done: list[str] = []
        for version, path in files:
            if version in applied:
                continue
            body = path.read_bytes()
            try:
                with conn.transaction():
                    conn.execute(body.decode("utf-8"))
                    conn.execute(
                        "INSERT INTO schema_migrations (version, checksum) VALUES (%s, %s)",
                        (version, hashlib.sha256(body).hexdigest()),
                    )
            except psycopg.Error as exc:
                raise MigrationError(
                    f"migration {version} ({path.name}) failed and was rolled back: {type(exc).__name__}: "
                    f"{str(exc).splitlines()[0] if str(exc) else ''}"
                ) from None
            done.append(version)
        if verifiers:
            with conn.transaction():
                for role, verifier in sorted(verifiers.items()):
                    exists = conn.execute("SELECT 1 FROM pg_roles WHERE rolname = %s", (role,)).fetchone()
                    if not exists:
                        raise MigrationError(f"role {role} does not exist")
                    conn.execute(
                        sql.SQL("ALTER ROLE {} PASSWORD {}").format(
                            sql.Identifier(role), sql.Literal(verifier)
                        )
                    )
        return done
    finally:
        conn.execute("SELECT pg_advisory_unlock(%s)", (ADVISORY_LOCK,))


def wait_for_db[T](
    connect: Callable[[int], T],
    *,
    wait_seconds: float,
    sleep: Callable[[float], None] = time.sleep,
    clock: Callable[[], float] = time.monotonic,
    log: Callable[[str], None] = print,
) -> T:
    """Call connect(timeout) until it succeeds; 5 s backoff, never sleeping past the wait limit (e10)."""
    deadline = clock() + wait_seconds
    attempt = 0
    while True:
        attempt += 1
        remaining = deadline - clock()
        try:
            return connect(max(2, min(5, int(remaining))))
        except psycopg.OperationalError as exc:
            first = str(exc).strip().splitlines()[0] if str(exc).strip() else type(exc).__name__
            log(f"migrate: database not reachable (attempt {attempt}): {first}")
        remaining = deadline - clock()
        if remaining <= 0:
            raise MigrationError(f"giving up after {attempt} attempt(s) within {wait_seconds:g} s")
        sleep(min(BACKOFF_SECONDS, remaining))


def _log(msg: str) -> None:
    print(msg, file=sys.stderr, flush=True)


def main(env: Mapping[str, str] | None = None) -> int:
    env = os.environ if env is None else env
    required = ("MSM_DB_HOST", "MSM_DB_ADMIN_USER", "MSM_DB_ADMIN_PASSWORD", "MSM_MIGRATIONS_DIR")
    missing = [k for k in required if not env.get(k)]
    if missing:
        _log(f"migrate: missing configuration: {', '.join(missing)}")
        return 2
    try:
        wait = float(env.get("MSM_MIGRATE_WAIT_SECONDS", DEFAULT_WAIT_SECONDS))
        port = int(env.get("MSM_DB_PORT", "5432"))
    except ValueError:
        _log("migrate: MSM_MIGRATE_WAIT_SECONDS and MSM_DB_PORT must be numbers")
        return 2
    passwords = {role: env[var] for role, var in ROLE_PASSWORD_ENV.items() if env.get(var)}

    def connect(timeout: int):
        return psycopg.connect(
            host=env["MSM_DB_HOST"],
            port=port,
            dbname=env.get("MSM_DB_NAME", "msm"),
            user=env["MSM_DB_ADMIN_USER"],
            password=env["MSM_DB_ADMIN_PASSWORD"],
            connect_timeout=timeout,
            application_name="msm-migrate",
            autocommit=True,
        )

    try:
        conn = wait_for_db(connect, wait_seconds=wait, log=_log)
        with conn:
            done = apply(conn, env["MSM_MIGRATIONS_DIR"], role_passwords=passwords)
    except MigrationError as exc:
        _log(f"migrate: {exc}")
        return 1
    except psycopg.Error as exc:
        _log(f"migrate: database error: {type(exc).__name__}")
        return 1
    _log(
        f"migrate: applied {len(done)} file(s){': ' + ', '.join(done) if done else ''}; passwords set for "
        f"{len(passwords)} role(s)"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
