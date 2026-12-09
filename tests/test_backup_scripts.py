"""T46: kubernetes/chart/files/backup.sh + restore.sh against the test PostgreSQL (plan 1.12, D1; a6), and the
backup CronJob / scripts ConfigMap of the chart.

The scripts are copied into tmp and run through run_tool's bash kind. pg_dump / pg_restore / psql are reached
through wrapper scripts in tmp/bin (the dev-postgres libraries are set per command there, never exported);
`date` is a stub in tmp/bin that hands out one UTC stamp per call, so several runs get distinct dump names.
The backup runs as role msm_backup (pg_read_all_data + INSERT on backup_run only); restore runs as the admin.
"""

from __future__ import annotations

import hashlib
import os
import secrets
import shutil
import time
from pathlib import Path

import factories as f
import pgharness
import psycopg
import pytest
import yaml
from psycopg import conninfo, sql
from subproc import run_tool

REPO = Path(__file__).resolve().parent.parent
CHART = REPO / "kubernetes" / "chart"
FILES = CHART / "files"
FN = "mr-server-management"
DUMP_NAME = r"msm-\d{8}T\d{6}Z\.dump"


def _pg_bin() -> tuple[str | None, str | None]:
    """(directory of the PG 18 client binaries, LD_LIBRARY_PATH for them or None)."""
    if os.environ.get("PG_BIN"):
        pg_bin = os.environ["PG_BIN"]
        return pg_bin, pgharness.child_env(pg_bin, base={})["LD_LIBRARY_PATH"]
    found = shutil.which("pg_dump")
    return (os.path.dirname(found), None) if found else (None, None)


@pytest.fixture
def tools(tmp_path):
    pg_bin, libs = _pg_bin()
    if pg_bin is None:
        if os.environ.get("CI"):
            pytest.fail("pg_dump/pg_restore/psql 18 are required in CI")
        pytest.skip("no PostgreSQL client binaries (PG_BIN or pg_dump on PATH)")
    bindir = tmp_path / "bin"
    bindir.mkdir()
    for tool in ("pg_dump", "pg_restore", "psql", "pg_isready"):
        prefix = f"LD_LIBRARY_PATH='{libs}' " if libs else ""
        (bindir / tool).write_text(
            f'#!/bin/sh\necho {tool} >> "$TOOL_CALLS"\n{prefix}exec \'{pg_bin}/{tool}\' "$@"\n'
        )
        (bindir / tool).chmod(0o700)
    # date stub: one stamp per call (20260101T0000NNZ), state in tmp
    (bindir / "date").write_text(
        "#!/bin/sh\n"
        'n=$(cat "$DATE_STUB_STATE" 2>/dev/null || echo 0); n=$((n + 1)); echo "$n" > "$DATE_STUB_STATE"\n'
        "printf '20260101T0000%02dZ\\n' \"$n\"\n"
    )
    (bindir / "date").chmod(0o700)
    for script in ("backup.sh", "restore.sh"):
        shutil.copy(FILES / script, tmp_path / script)
    backup_dir = tmp_path / "backup"
    backup_dir.mkdir()
    return tmp_path


def _libpq_env(dsn: str) -> dict[str, str]:
    p = conninfo.conninfo_to_dict(dsn)
    env = {
        "PGHOST": str(p.get("host") or ""),
        "PGPORT": str(p.get("port") or "5432"),
        "PGDATABASE": str(p["dbname"]),
    }
    env["PGUSER"] = str(p.get("user") or "")
    if p.get("passfile"):
        env["PGPASSFILE"] = str(p["passfile"])
    return {k: v for k, v in env.items() if v}


@pytest.fixture
def source(fresh_db):
    """A migrated database with some rows; msm_backup can log in (a throwaway password when the server
    authenticates, removed again afterwards)."""
    with f.migrated(fresh_db) as conn:
        gid = f.group(conn, "cluster")
        for name in ("mr-alpha-server", "mr-beta-server", "mr-gamma-box"):
            hid = f.host(conn, name, group_id=gid)
            conn.execute("INSERT INTO host_lock (host_id) VALUES (%s)", (hid,))
            f.event(conn, hid)
        password = None
        if conninfo.conninfo_to_dict(fresh_db).get("passfile"):
            password = secrets.token_hex(24)
            conn.execute(sql.SQL("ALTER ROLE msm_backup PASSWORD {}").format(sql.Literal(password)))
        try:
            yield fresh_db, conn, password
        finally:
            if password is not None:
                conn.execute("ALTER ROLE msm_backup PASSWORD NULL")


def _backup_env(tmp: Path, dsn: str, password: str | None, **extra) -> dict[str, str]:
    env = _libpq_env(dsn)
    env.pop("PGPASSFILE", None)
    env["PGUSER"] = "msm_backup"
    if password is not None:
        env["PGPASSWORD"] = password
    env |= {"BACKUP_DIR": str(tmp / "backup"), "DATE_STUB_STATE": str(tmp / "date.state")}
    env["TOOL_CALLS"] = str(tmp / "calls.log")
    env["PATH"] = f"{tmp / 'bin'}:{os.environ.get('PATH', os.defpath)}"
    return env | extra


def run_backup(tmp: Path, dsn: str, password: str | None, **extra):
    env = _backup_env(tmp, dsn, password, **extra)
    return run_tool("bash", ["bash", str(tmp / "backup.sh")], env, tmp, cwd=tmp, timeout=120)


def run_restore(tmp: Path, dsn: str, *args: str, **extra: str):
    env = _libpq_env(dsn) | {"PATH": f"{tmp / 'bin'}:{os.environ.get('PATH', os.defpath)}"}
    env |= {"TOOL_CALLS": str(tmp / "calls.log")} | extra
    return run_tool("bash", ["bash", str(tmp / "restore.sh"), *args], env, tmp, cwd=tmp, timeout=120)


def stub_pg_isready(tmp: Path, fail_times: int | None) -> None:
    """Replace the pg_isready wrapper: exit 2 (no response, like a NetworkPolicy REJECT) on the first
    `fail_times` calls, then 0; None = never ready. Each call and its arguments go to the calls log."""
    stub = tmp / "bin" / "pg_isready"
    limit = -1 if fail_times is None else fail_times
    stub.write_text(
        "#!/bin/sh\n"
        'echo "pg_isready $*" >> "$TOOL_CALLS"\n'
        'n=$(grep -c "^pg_isready" "$TOOL_CALLS")\n'
        f'if [ {limit} -lt 0 ] || [ "$n" -le {limit} ]; then exit 2; fi\n'
        "exit 0\n"
    )
    stub.chmod(0o700)


def calls(tmp: Path) -> list[str]:
    log = tmp / "calls.log"
    return log.read_text().splitlines() if log.exists() else []


def listing(tmp: Path) -> list[str]:
    return sorted(p.name for p in (tmp / "backup").iterdir())


def counts(dsn: str) -> dict[str, int]:
    with psycopg.connect(dsn, autocommit=True) as conn:
        tables = [r[0] for r in conn.execute("SELECT tablename FROM pg_tables WHERE schemaname = 'public'")]
        return {
            t: conn.execute(sql.SQL("SELECT count(*) FROM {}").format(sql.Identifier(t))).fetchone()[0]
            for t in sorted(tables)
        }


def runs(conn) -> list[tuple]:
    return conn.execute(
        "SELECT status, file_name, size_bytes, sha256, message FROM backup_run ORDER BY id"
    ).fetchall()


# ---------------------------------------------------------------- backup


def test_backup_as_msm_backup_writes_dump_sha256_and_an_ok_backup_run(tools, source):
    dsn, conn, password = source
    res = run_backup(tools, dsn, password)
    assert res.returncode == 0, res.stderr
    assert listing(tools) == ["msm-20260101T000001Z.dump", "msm-20260101T000001Z.dump.sha256"]
    dump = tools / "backup" / "msm-20260101T000001Z.dump"
    data = dump.read_bytes()
    digest = hashlib.sha256(data).hexdigest()
    assert (tools / "backup" / "msm-20260101T000001Z.dump.sha256").read_text() == f"{digest}  {dump.name}\n"
    assert data[:5] == b"PGDMP"  # custom format
    ((status, name, size, sha, _msg),) = runs(conn)
    assert (status, name, size, sha) == ("ok", dump.name, len(data), digest)
    started = conn.execute("SELECT started_at AT TIME ZONE 'UTC' FROM backup_run").fetchone()[0]
    assert started.isoformat() == "2026-01-01T00:00:01"
    assert oct(dump.stat().st_mode & 0o777) == "0o600"


def test_five_runs_keep_three_and_only_dump_files_are_ever_deleted(tools, source):
    dsn, conn, password = source
    foreign = ["notes.txt", "msm-manual.dump", "msm-20250101T000000Z.dump.part", "msm-2025.dump"]
    for name in foreign:
        (tools / "backup" / name).write_text("keep me\n")
    for _ in range(5):
        res = run_backup(tools, dsn, password, KEEP="3")
        assert res.returncode == 0, res.stderr
    kept = [f"msm-20260101T00000{n}Z.dump" for n in (3, 4, 5)]
    assert listing(tools) == sorted(foreign + kept + [k + ".sha256" for k in kept])
    assert [r[0] for r in runs(conn)] == ["ok"] * 5


def test_stale_leftovers_of_killed_runs_are_removed_fresh_and_foreign_files_kept(tools, source):
    # B19:l6: a killed run leaves its .part, a failed rename an orphan .sha256; only those (exact name
    # pattern, older than a day, .sha256 without its dump) are removed;
    # a fresh one may belong to a running job
    dsn, _conn, password = source
    bdir = tools / "backup"
    old = {
        "msm-20250101T000000Z.dump.part": True,
        "msm-20250103T000000Z.dump.sha256": True,
        "msm-manual.dump.part": False,
        "notes.part": False,
        "msm-20250105T000000Z.dump": False,
        "msm-20250105T000000Z.dump.sha256": False,
    }
    fresh = ["msm-20250102T000000Z.dump.part", "msm-20250104T000000Z.dump.sha256"]
    two_days_ago = time.time() - 2 * 86400
    for name in [*old, *fresh]:
        (bdir / name).write_text("x\n")
    for name in old:
        os.utime(bdir / name, (two_days_ago, two_days_ago))
    res = run_backup(tools, dsn, password)
    assert res.returncode == 0, res.stderr
    left = set(listing(tools))
    assert not left & {n for n, stale in old.items() if stale}
    assert {n for n, stale in old.items() if not stale} | set(fresh) <= left
    assert "removed stale msm-20250101T000000Z.dump.part" in res.stderr


@pytest.mark.parametrize("keep", ["0", "00", "-1", "abc", "3x", " 3"])
def test_an_invalid_keep_deletes_nothing_and_exits_1(tools, source, keep):
    dsn, conn, password = source
    assert run_backup(tools, dsn, password).returncode == 0
    assert run_backup(tools, dsn, password).returncode == 0
    before = listing(tools)
    res = run_backup(tools, dsn, password, KEEP=keep)
    assert res.returncode == 1 and "KEEP must be an integer >= 1" in res.stderr
    assert listing(tools) == before and len(before) == 4
    assert [r[0] for r in runs(conn)] == ["ok", "ok", "failed"]
    assert "nothing deleted" in runs(conn)[-1][4]


def test_a_failing_dump_leaves_no_file_and_exits_1(tools, source):
    dsn, conn, password = source
    res = run_backup(tools, dsn, password, PGDATABASE="msm_no_such_database")
    assert res.returncode == 1 and "FAILED" in res.stderr
    assert listing(tools) == []
    assert runs(conn) == []  # the failed run could not be recorded in a database that does not exist


def test_a_failed_insert_fails_the_run(tools, source):
    # msm_backup may INSERT into backup_run only; a run whose role cannot insert must not report success
    dsn, conn, password = source
    conn.execute("REVOKE INSERT ON backup_run FROM msm_backup")
    try:
        res = run_backup(tools, dsn, password)
    finally:
        conn.execute("GRANT INSERT ON backup_run TO msm_backup")
    assert res.returncode == 1 and "cannot insert the backup_run row" in res.stderr


def test_the_backup_role_cannot_write_other_tables(source):
    _dsn, conn, _password = source
    conn.execute("SET ROLE msm_backup")
    try:
        with pytest.raises(psycopg.errors.InsufficientPrivilege):
            conn.execute("DELETE FROM host")
    finally:
        conn.execute("RESET ROLE")


# ---------------------------------------------------------------- wait for the database (G10)
# k3s's NetworkPolicy controller admits a new pod ~0.5 s after its start; until then the connection is
# refused. backup.sh and restore.sh therefore poll pg_isready (bounded by PG_WAIT_SECONDS) before their first
# connection.


def test_backup_waits_until_postgres_answers_then_dumps(tools, source):
    dsn, conn, password = source
    stub_pg_isready(tools, 2)
    res = run_backup(tools, dsn, password)
    assert res.returncode == 0, res.stderr
    log = calls(tools)
    probes = [c for c in log if c.startswith("pg_isready")]
    assert len(probes) == 3 and all("-t 2" in c for c in probes)
    first_db = next(i for i, c in enumerate(log) if c in ("pg_dump", "psql"))
    assert first_db > max(i for i, c in enumerate(log) if c.startswith("pg_isready"))
    assert listing(tools) == ["msm-20260101T000001Z.dump", "msm-20260101T000001Z.dump.sha256"]
    assert [r[0] for r in runs(conn)] == ["ok"]


def test_backup_gives_up_after_pg_wait_seconds_with_a_clear_message(tools, source):
    dsn, conn, password = source
    stub_pg_isready(tools, None)
    t0 = time.monotonic()
    res = run_backup(tools, dsn, password, PG_WAIT_SECONDS="3")
    elapsed = time.monotonic() - t0
    assert res.returncode == 1, res.stderr
    assert "PostgreSQL not reachable after 3 s" in res.stderr
    assert 2 <= elapsed < 8  # bounded: PG_WAIT_SECONDS, not one 2 s pg_isready per second
    assert "pg_dump" not in calls(tools)
    assert listing(tools) == []
    ((status, _n, _s, _h, msg),) = runs(conn)  # the failure is recorded (best effort) as usual
    assert status == "failed" and "PostgreSQL not reachable after 3 s" in msg


@pytest.mark.parametrize("wait", ["0", "00", "-1", "abc", "1.5", " 3"])
def test_backup_refuses_an_invalid_pg_wait_seconds(tools, source, wait):
    dsn, _conn, password = source
    res = run_backup(tools, dsn, password, PG_WAIT_SECONDS=wait)
    assert res.returncode == 1 and "PG_WAIT_SECONDS must be an integer >= 1" in res.stderr
    assert "pg_dump" not in calls(tools) and listing(tools) == []


# ---------------------------------------------------------------- restore


@pytest.fixture
def dumped(tools, source):
    dsn, conn, password = source
    at_dump = counts(dsn)  # the ok backup_run row is inserted after the dump, so it is not in the dump
    res = run_backup(tools, dsn, password)
    assert res.returncode == 0, res.stderr
    return tools, dsn, conn, tools / "backup" / "msm-20260101T000001Z.dump", at_dump


def test_restore_into_an_empty_database_gives_equal_counts(dumped, pg_server):
    tmp, _dsn, _conn, dump, at_dump = dumped
    target = pg_server.create_db()
    try:
        res = run_restore(tmp, target, "--yes", str(dump))
        assert res.returncode == 0, res.stderr
        assert at_dump["host"] == 3 and at_dump["event"] == 3 and at_dump["backup_run"] == 0
        assert counts(target) == at_dump
    finally:
        pg_server.drop_db(target)


def test_restore_over_the_database_needs_force_and_returns_it_to_the_dump(dumped):
    # B19:r2: replacing a non-empty database is a separate, explicit switch (--yes --force -> --clean)
    tmp, dsn, conn, dump, at_dump = dumped
    f.host(conn, "mr-delta-box")
    conn.execute("DELETE FROM event")
    assert counts(dsn) != at_dump
    res = run_restore(tmp, dsn, "--yes", "--force", str(dump))
    assert res.returncode == 0, res.stderr
    assert counts(dsn) == at_dump
    db = conninfo.conninfo_to_dict(dsn)["dbname"]
    assert f"database {db}" in res.stderr and "NOT EMPTY" in res.stderr


def test_yes_alone_refuses_a_non_empty_target_and_changes_nothing(dumped):
    # B19:r2: a drill started with the pod's usual PGDATABASE must not replace the production data
    tmp, dsn, conn, dump, at_dump = dumped
    f.host(conn, "mr-delta-box")
    before = counts(dsn)
    assert before != at_dump
    res = run_restore(tmp, dsn, "--yes", str(dump))
    assert res.returncode == 1, res.stderr
    db = conninfo.conninfo_to_dict(dsn)["dbname"]
    assert "not empty" in res.stderr and f"database {db}" in res.stderr and "--force" in res.stderr
    assert counts(dsn) == before


def test_the_target_is_named_before_the_restore_starts(dumped, pg_server):
    tmp, _dsn, _conn, dump, _at_dump = dumped
    target = pg_server.create_db()
    try:
        res = run_restore(tmp, target, "--yes", str(dump))
        assert res.returncode == 0, res.stderr
        db = conninfo.conninfo_to_dict(target)["dbname"]
        lines = res.stderr.splitlines()
        first_target = next(i for i, ln in enumerate(lines) if f"target: database {db}" in ln)
        assert "empty" in lines[first_target]
        assert first_target < next(i for i, ln in enumerate(lines) if "restored into" in ln)
    finally:
        pg_server.drop_db(target)


def test_restore_without_yes_only_verifies(dumped, pg_server):
    tmp, _dsn, _conn, dump, _at_dump = dumped
    target = pg_server.create_db()
    try:
        res = run_restore(tmp, target, str(dump))
        assert res.returncode == 0 and "verified" in res.stderr
        assert counts(target) == {}
    finally:
        pg_server.drop_db(target)


@pytest.mark.parametrize(
    "damage", ["flip-byte", "truncate-with-new-sha", "no-sha256-file", "bad-sha256-file"]
)
def test_a_corrupt_dump_is_refused_with_exit_1_and_changes_nothing(dumped, pg_server, damage):
    tmp, _dsn, _conn, dump, _at_dump = dumped
    data = bytearray(dump.read_bytes())
    sumfile = Path(f"{dump}.sha256")
    if damage == "flip-byte":
        data[len(data) // 2] ^= 0xFF
        dump.write_bytes(bytes(data))
    elif damage == "truncate-with-new-sha":
        dump.write_bytes(bytes(data[: len(data) // 3]))
        sumfile.write_text(f"{hashlib.sha256(dump.read_bytes()).hexdigest()}  {dump.name}\n")
    elif damage == "no-sha256-file":
        sumfile.unlink()
    else:
        sumfile.write_text("not-a-checksum\n")
    target = pg_server.create_db()
    try:
        res = run_restore(tmp, target, "--yes", str(dump))
        assert res.returncode == 1, res.stderr
        assert counts(target) == {}
    finally:
        pg_server.drop_db(target)


@pytest.mark.parametrize(
    "args",
    [
        [],
        ["--yes"],
        ["--force", "x.dump"],
        ["--yes", "--force"],
        ["a.dump", "b.dump"],
        ["--yes", "--yes", "x.dump"],
    ],
)
def test_restore_usage_exit_2(tools, fresh_db, args):
    assert run_restore(tools, fresh_db, *args).returncode == 2


def test_restore_waits_until_postgres_answers_then_restores(dumped, pg_server):
    tmp, _dsn, _conn, dump, at_dump = dumped
    target = pg_server.create_db()
    try:
        (tmp / "calls.log").unlink()
        stub_pg_isready(tmp, 2)
        res = run_restore(tmp, target, "--yes", str(dump))
        assert res.returncode == 0, res.stderr
        log = calls(tmp)
        probes = [i for i, c in enumerate(log) if c.startswith("pg_isready")]
        assert len(probes) == 3 and all("-t 2" in log[i] for i in probes)
        assert log.index("psql") > max(probes)  # the first connection comes after the wait
        assert counts(target) == at_dump
    finally:
        pg_server.drop_db(target)


def test_restore_gives_up_after_pg_wait_seconds_and_changes_nothing(dumped, pg_server):
    tmp, _dsn, _conn, dump, _at_dump = dumped
    target = pg_server.create_db()
    try:
        (tmp / "calls.log").unlink()
        stub_pg_isready(tmp, None)
        t0 = time.monotonic()
        res = run_restore(tmp, target, "--yes", str(dump), PG_WAIT_SECONDS="3")
        elapsed = time.monotonic() - t0
        assert res.returncode == 1, res.stderr
        assert "PostgreSQL not reachable after 3 s" in res.stderr
        assert 2 <= elapsed < 8
        assert "psql" not in calls(tmp)
        assert counts(target) == {}
    finally:
        pg_server.drop_db(target)


def test_restore_verify_only_needs_no_database(dumped):
    # without --yes nothing connects, so nothing waits (a check of a dump works with the database down)
    tmp, _dsn, _conn, dump, _at_dump = dumped
    (tmp / "calls.log").unlink()
    stub_pg_isready(tmp, None)
    res = run_restore(tmp, "dbname=msm_unused host=/nonexistent", str(dump), PG_WAIT_SECONDS="1")
    assert res.returncode == 0 and "verified" in res.stderr, res.stderr
    assert not [c for c in calls(tmp) if c.startswith("pg_isready")]


@pytest.mark.parametrize("wait", ["0", "abc"])
def test_restore_refuses_an_invalid_pg_wait_seconds(dumped, wait):
    tmp, dsn, _conn, dump, _at_dump = dumped
    (tmp / "calls.log").unlink()
    res = run_restore(tmp, dsn, "--yes", str(dump), PG_WAIT_SECONDS=wait)
    assert res.returncode == 1 and "PG_WAIT_SECONDS must be an integer >= 1" in res.stderr
    assert "psql" not in calls(tmp) and calls(tmp).count("pg_restore") == 1  # only the --list check


# ---------------------------------------------------------------- shellcheck


@pytest.mark.parametrize("script", ["backup.sh", "restore.sh"])
def test_shellcheck_clean(tmp_path, script):
    found = os.environ.get("SHELLCHECK") or shutil.which("shellcheck")
    if not found or not os.path.isfile(found):
        if os.environ.get("CI"):  # B18-n2: CI installs shellcheck - a missing one must fail, never skip
            pytest.fail("shellcheck is required in CI (set SHELLCHECK=PATH)")
        pytest.skip("shellcheck not installed (set SHELLCHECK=PATH)")
    local = tmp_path / "shellcheck"
    shutil.copy(found, local)
    local.chmod(0o700)
    shutil.copy(FILES / script, tmp_path / script)
    res = run_tool("stub", [str(local), "-S", "style", str(tmp_path / script)], {}, tmp_path, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr


# ---------------------------------------------------------------- chart: CronJob + ConfigMap


def _helm() -> str | None:
    for cand in (os.environ.get("HELM"), shutil.which("helm"), "/opt/data/cache/tools/bin/helm"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


@pytest.fixture(scope="module")
def rendered(tmp_path_factory):
    helm = _helm()
    if helm is None:
        if os.environ.get("CI"):
            pytest.fail("helm is required in CI")
        pytest.skip("helm not found")
    tmp = tmp_path_factory.mktemp("chart")
    shutil.copytree(CHART, tmp / "chart")
    cmd = (
        'export KUBECONFIG="$PWD/kubeconfig" HELM_CACHE_HOME="$PWD/.helm/cache" '
        'HELM_CONFIG_HOME="$PWD/.helm/config" HELM_DATA_HOME="$PWD/.helm/data"; : > "$KUBECONFIG"; '
        f'exec "$HELM" template {FN} chart --namespace server-management -f chart/ci/test-values.yaml'
    )
    res = run_tool("bash", ["bash", "-c", cmd, "helm"], {"HELM": helm}, tmp, cwd=tmp, timeout=120)
    assert res.returncode == 0, res.stderr
    return [d for d in yaml.safe_load_all(res.stdout) if d]


def _one(docs, kind, name):
    (doc,) = [d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name]
    return doc


def test_chart_cronjob_runs_backup_sh_as_msm_backup(rendered):
    cj = _one(rendered, "CronJob", f"{FN}-backup")
    spec = cj["spec"]
    assert spec["schedule"] == "30 3 * * *" and spec["concurrencyPolicy"] == "Forbid"
    job = spec["jobTemplate"]["spec"]
    assert job["backoffLimit"] == 1
    pod = job["template"]["spec"]
    labels = job["template"]["metadata"]["labels"]
    policy = _one(rendered, "NetworkPolicy", f"{FN}-postgres")
    backup_peer = policy["spec"]["ingress"][0]["from"][1]["podSelector"]["matchLabels"]
    assert all(labels.get(k) == v for k, v in backup_peer.items())  # the postgres NetworkPolicy lets it in
    assert pod["restartPolicy"] == "Never" and pod["automountServiceAccountToken"] is False
    assert pod["securityContext"]["runAsUser"] == 999 and pod["securityContext"]["runAsNonRoot"] is True
    (c,) = pod["containers"]
    sts = _one(rendered, "StatefulSet", f"{FN}-postgres")
    assert c["image"] == sts["spec"]["template"]["spec"]["containers"][0]["image"]  # same pinned postgres
    assert c["command"] == ["bash", "/scripts/backup.sh"]
    assert c["securityContext"]["readOnlyRootFilesystem"] is True
    env = {e["name"]: e.get("value", e.get("valueFrom")) for e in c["env"]}
    assert env["PGUSER"] == "msm_backup" and env["PGHOST"] == f"{FN}-postgres" and env["PGDATABASE"] == "msm"
    assert env["PGPASSWORD"] == {"secretKeyRef": {"name": "server-management-db", "key": "backup-password"}}
    assert env["KEEP"] == "14" and env["BACKUP_DIR"] == "/backup"
    refs = [e["valueFrom"]["secretKeyRef"]["key"] for e in c["env"] if "valueFrom" in e]
    assert refs == ["backup-password"]
    mounts = {m["name"]: m for m in c["volumeMounts"]}
    assert mounts["backup"]["mountPath"] == "/backup" and mounts["scripts"]["readOnly"] is True
    vols = {v["name"]: v for v in pod["volumes"]}
    assert vols["backup"]["persistentVolumeClaim"]["claimName"] == f"{FN}-backup"
    assert vols["scripts"]["configMap"]["name"] == f"{FN}-scripts"


def test_chart_configmap_carries_the_scripts_verbatim(rendered):
    cm = _one(rendered, "ConfigMap", f"{FN}-scripts")
    assert cm["data"] == {s: (FILES / s).read_text() for s in ("backup.sh", "restore.sh")}
