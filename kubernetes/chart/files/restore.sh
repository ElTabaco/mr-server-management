#!/usr/bin/env bash
# restore.sh - restore one dump written by backup.sh (plan 1.12; runbook docs/deploy-runbook.md).
#
#   restore.sh DUMP          check only: the .sha256 next to DUMP matches and pg_restore can read the archive
#   restore.sh --yes DUMP    check, then pg_restore --clean --if-exists --single-transaction --exit-on-error into
#                            PGDATABASE (every object of the dump is dropped and re-created; all or nothing)
#
# Connection from the libpq environment (PGHOST, PGPORT, PGDATABASE, PGUSER = the admin role msm_admin,
# PGPASSWORD from the Secret) - never on the command line. Stop the API first (scale the Deployment to 0).
# Exit 0 = verified (and restored with --yes); 1 = corrupt/unreadable dump or restore failed (with
# --single-transaction nothing was changed); 2 = usage.
set -euo pipefail

usage() {
    sed -n '2,12p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
    exit 2
}
die() {
    printf 'restore: %s\n' "$*" >&2
    exit 1
}

yes=0
if [ "${1:-}" = "--yes" ]; then
    yes=1
    shift
fi
[ "$#" -eq 1 ] || usage
case "$1" in -*) usage ;; esac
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

pg_restore --no-password --clean --if-exists --single-transaction --exit-on-error -d "${PGDATABASE:?PGDATABASE must be set}" "$dump" ||
    die "pg_restore failed; the single transaction was rolled back"
echo "restore: restored into database $PGDATABASE" >&2
