#!/usr/bin/env bash
# restore.sh - restore one dump written by backup.sh (plan 1.12; docs/backup-restore.md, kubernetes/restore-job.yaml).
#
#   restore.sh DUMP                 check only: the .sha256 next to DUMP matches and pg_restore can read it
#   restore.sh --yes DUMP           check, then restore into PGDATABASE ONLY when that database is EMPTY (no
#                                   user relation); a non-empty target is refused with exit 1, nothing changed
#   restore.sh --yes --force DUMP   check, then pg_restore --clean --if-exists into a NON-EMPTY PGDATABASE (every
#                                   object of the dump is dropped and re-created; objects the dump lacks stay)
#
# Every restore runs --single-transaction --exit-on-error (all or nothing). The target (host, port, database,
# empty or not) is printed before anything is changed. A real restore goes into a FRESH database (drop/create
# msm, then --yes): --force keeps objects of a newer migration that the dump does not know.
# Connection from the libpq environment (PGHOST, PGPORT, PGDATABASE, PGUSER = the admin role msm_admin,
# PGPASSWORD from the Secret) - never on the command line. PG_WAIT_SECONDS (integer >= 1, default 60): with
# --yes, wait that long for PostgreSQL (pg_isready) before the first connection (NetworkPolicy start delay).
# Argo CD self-heal reverts a manual scale-down: suspend auto-sync first (docs/backup-restore.md), then scale
# the API to 0.
# Exit 0 = verified (and restored with --yes); 1 = corrupt/unreadable dump, non-empty target without --force or
# restore failed (with --single-transaction nothing was changed); 2 = usage.
set -euo pipefail

usage() {
    sed -n '2,19p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
}
die() {
    printf 'restore: %s\n' "$*" >&2
    exit 1
}

yes=0
force=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --yes) [ "$yes" = 0 ] || usage; yes=1 ;;
        --force) [ "$force" = 0 ] || usage; force=1 ;;
        -*) usage ;;
        *) break ;;
    esac
    shift
done
[ "$#" -eq 1 ] || usage
[ "$force" = 0 ] || [ "$yes" = 1 ] || usage
dump="$1"

[ -f "$dump" ] || die "no such dump: $dump"
sumfile="$dump.sha256"
[ -f "$sumfile" ] || die "missing checksum file $sumfile"
want="$(cut -d' ' -f1 < "$sumfile")"
[[ "$want" =~ ^[0-9a-f]{64}$ ]] || die "malformed checksum file $sumfile"
got="$(sha256sum < "$dump" | cut -d' ' -f1)"
[ "$got" = "$want" ] || die "sha256 mismatch: $dump is corrupt"
pg_restore --list "$dump" > /dev/null 2>&1 || die "pg_restore cannot read $dump"
echo "restore: $dump verified (sha256 $got)" >&2
[ "$yes" = 1 ] || exit 0

db="${PGDATABASE:?PGDATABASE must be set}"
where="database $db on host ${PGHOST:-local socket} port ${PGPORT:-5432}"
# k3s's NetworkPolicy controller admits a new pod's IP only ~0.5 s after the container started; until then
# PostgreSQL refuses the connection. Wait (bounded) until it answers before the first connection.
wait_s="${PG_WAIT_SECONDS:-60}"
[[ "$wait_s" =~ ^[0-9]+$ ]] && [ "$((10#$wait_s))" -ge 1 ] || die "PG_WAIT_SECONDS must be an integer >= 1"
wait_s=$((10#$wait_s))
deadline=$((SECONDS + wait_s))
until pg_isready -q -t 2; do
    [ "$SECONDS" -lt "$deadline" ] || die "PostgreSQL not reachable after $wait_s s ($where); nothing changed"
    sleep 1
done
# user relations of the target: everything outside pg_catalog, information_schema, pg_toast and temp schemas
relations="$(psql -X -q -At -v ON_ERROR_STOP=1 --no-password -d "$db" -c "SELECT count(*) FROM pg_class c
    JOIN pg_namespace n ON n.oid = c.relnamespace
    WHERE n.nspname NOT IN ('pg_catalog', 'information_schema', 'pg_toast')
      AND n.nspname NOT LIKE 'pg\_temp\_%' AND n.nspname NOT LIKE 'pg\_toast\_temp\_%'")" ||
    die "cannot inspect the target $where"
[[ "$relations" =~ ^[0-9]+$ ]] || die "cannot inspect the target $where"
if [ "$relations" = 0 ]; then
    echo "restore: target: $where (empty)" >&2
    clean=()
elif [ "$force" = 1 ]; then
    echo "restore: target: $where is NOT EMPTY ($relations relations): --force, its objects are replaced" >&2
    clean=(--clean --if-exists)
else
    die "target $where is not empty ($relations relations); restore into a fresh database, or add --force to replace its objects"
fi

pg_restore --no-password "${clean[@]}" --single-transaction --exit-on-error -d "$db" "$dump" ||
    die "pg_restore failed; the single transaction was rolled back"
echo "restore: restored into $where" >&2
