#!/usr/bin/env bash
# backup.sh - nightly PostgreSQL dump of mr-server-management (plan 1.12, D1; chart CronJob `backup`).
#
# Runs in the postgres image as role msm_backup (pg_read_all_data + INSERT on backup_run only). Connection from
# the libpq environment: PGHOST, PGPORT, PGDATABASE, PGUSER and PGPASSWORD (Secret reference in the CronJob) -
# never on the command line.
#   BACKUP_DIR   directory on the backup PV (default /backup)
#   KEEP         number of dumps to keep, an integer >= 1 (default 14). An invalid KEEP deletes nothing and
#                fails the run before any dump.
#   PG_WAIT_SECONDS  how long to wait for PostgreSQL before the first connection, an integer >= 1 (default 60):
#                pg_isready -t 2 once a second; the NetworkPolicy admits a new pod only ~0.5 s after its start.
# Steps: pg_dump -Fc -> msm-<UTC>.dump.part -> pg_restore --list (readable archive) -> msm-<UTC>.dump.sha256 ->
# rename to msm-<UTC>.dump -> delete all but the newest KEEP files named exactly msm-YYYYMMDDTHHMMSSZ.dump
# (and their .sha256; nothing else is ever deleted) -> INSERT one backup_run row (status ok).
# Before the dump, leftovers of killed runs older than a day (msm-<UTC>.dump.part, a msm-<UTC>.dump.sha256 without
# its dump) are removed. Any failure: the run's own .part file is removed, one backup_run row with status failed is inserted (best
# effort) and the script exits 1. Exit 0 only when every step succeeded.
set -euo pipefail
umask 077

BACKUP_DIR="${BACKUP_DIR:-/backup}"
KEEP="${KEEP:-14}"
PG_WAIT_SECONDS="${PG_WAIT_SECONDS:-60}"
NAME_RE='^msm-[0-9]{8}T[0-9]{6}Z\.dump$'

log() { printf 'backup: %s\n' "$*" >&2; }

stamp="$(date -u +%Y%m%dT%H%M%SZ)"
started="${stamp:0:4}-${stamp:4:2}-${stamp:6:2}T${stamp:9:2}:${stamp:11:2}:${stamp:13:2}Z"
name="msm-$stamp.dump"
part="$BACKUP_DIR/$name.part"
created_part=0

record() { # status file_name size sha256 message
    psql -X -q -v ON_ERROR_STOP=1 -v started="$started" -v status="$1" -v file="$2" -v size="$3" \
        -v sha="$4" -v msg="$5" > /dev/null << 'SQL'
INSERT INTO backup_run (started_at, finished_at, file_name, size_bytes, sha256, status, message)
VALUES (:'started'::timestamptz, now(), NULLIF(:'file', ''), NULLIF(:'size', '')::bigint, NULLIF(:'sha', ''),
        :'status', NULLIF(:'msg', ''));
SQL
}

fail() {
    trap - ERR
    log "FAILED: $*"
    if [ "$created_part" = 1 ]; then
        rm -f -- "$part"
    fi
    record failed "" "" "" "$*" || log "could not record the failed run in backup_run"
    exit 1
}
trap 'fail "command failed at line $LINENO (exit $?)"' ERR

case "$KEEP" in
    '' | *[!0-9]*) fail "KEEP must be an integer >= 1 (nothing deleted)" ;;
esac
[ "$((10#$KEEP))" -ge 1 ] || fail "KEEP must be an integer >= 1 (nothing deleted)"
KEEP=$((10#$KEEP))
case "$PG_WAIT_SECONDS" in
    '' | *[!0-9]*) fail "PG_WAIT_SECONDS must be an integer >= 1" ;;
esac
[ "$((10#$PG_WAIT_SECONDS))" -ge 1 ] || fail "PG_WAIT_SECONDS must be an integer >= 1"
PG_WAIT_SECONDS=$((10#$PG_WAIT_SECONDS))
[ -d "$BACKUP_DIR" ] && [ -w "$BACKUP_DIR" ] || fail "BACKUP_DIR is not a writable directory"
[ ! -e "$BACKUP_DIR/$name" ] && [ ! -e "$part" ] || fail "$name exists already"

# Leftovers of killed runs (B19:l6), older than a day: msm-<UTC>.dump.part, and msm-<UTC>.dump.sha256 whose dump
# is gone (failed rename). Exact name patterns only; a fresh file may belong to a job that still runs.
mapfile -t stale < <(find "$BACKUP_DIR" -maxdepth 1 -type f -mmin +1440 -name 'msm-*.dump.*' -printf '%f\n' | sort)
for f in "${stale[@]}"; do
    if [[ "$f" =~ ^msm-[0-9]{8}T[0-9]{6}Z\.dump\.part$ ]] ||
        { [[ "$f" =~ ^msm-[0-9]{8}T[0-9]{6}Z\.dump\.sha256$ ]] && [ ! -e "$BACKUP_DIR/${f%.sha256}" ]; }; then
        rm -f -- "${BACKUP_DIR:?}/$f"
        log "removed stale $f"
    fi
done

# k3s's NetworkPolicy controller admits a new pod's IP only ~0.5 s after the container started; until then
# PostgreSQL refuses the connection. Wait (bounded) until it answers before the first connection.
deadline=$((SECONDS + PG_WAIT_SECONDS))
until pg_isready -q -t 2; do
    [ "$SECONDS" -lt "$deadline" ] ||
        fail "PostgreSQL not reachable after $PG_WAIT_SECONDS s (host ${PGHOST:-local socket} port ${PGPORT:-5432})"
    sleep 1
done

created_part=1
pg_dump -Fc --no-password -f "$part" || fail "pg_dump failed"
pg_restore --list "$part" > /dev/null || fail "pg_restore --list cannot read the dump"
sha="$(sha256sum "$part" | cut -d' ' -f1)"
size="$(wc -c < "$part" | tr -d ' ')"
printf '%s  %s\n' "$sha" "$name" > "$BACKUP_DIR/$name.sha256" || fail "cannot write $name.sha256"
mv -- "$part" "$BACKUP_DIR/$name" || fail "cannot rename the dump"
created_part=0
log "dump $name: $size bytes, sha256 $sha"

mapfile -t dumps < <(find "$BACKUP_DIR" -maxdepth 1 -type f -name 'msm-*.dump' -printf '%f\n' | grep -E "$NAME_RE" | sort)
excess=$((${#dumps[@]} - KEEP))
for ((i = 0; i < excess; i++)); do
    rm -f -- "$BACKUP_DIR/${dumps[$i]}" "$BACKUP_DIR/${dumps[$i]}.sha256"
    log "deleted ${dumps[$i]} (keep $KEEP)"
done

record ok "$name" "$size" "$sha" "kept $((${#dumps[@]} < KEEP ? ${#dumps[@]} : KEEP)) dump(s)" ||
    fail "cannot insert the backup_run row"
log "ok"
