#!/bin/sh
# pgdata-check (P2-D3): initContainer `pgdata-check` of the PostgreSQL StatefulSet, runs as the postgres
# uid/gid of the pod (never root) BEFORE PostgreSQL starts. PostgreSQL only uses a data directory that its own
# user owns with mode 0700 (it also accepts 0750; this chart demands exactly what runbook G05 prepares). On an
# NFS export with all_squash every directory a client creates belongs to the squashed user, so the data
# directory is prepared ON THE NFS SERVER and mounted as PGDATA itself; this check turns a wrong directory into
# one readable message instead of an entrypoint/initdb error loop.
# Env:  PGDATA        absolute path of the data directory (the mounted PV root)
#       PGDATA_OWNER  expected numeric owner uid:gid (postgres.securityContext.runAsUser:runAsGroup)
# Exit: 0 owner and mode match, 1 missing directory or wrong owner/mode, 2 bad settings.
set -u

say() { printf 'pgdata-check: %s\n' "$*"; }
err() { printf 'pgdata-check: %s\n' "$*" >&2; }

dir="${PGDATA:-}"
owner="${PGDATA_OWNER:-}"
case "$dir" in
    /*) ;;
    *)
        err "PGDATA must be an absolute path, got '$dir'"
        exit 2
        ;;
esac
uid="${owner%%:*}"
gid="${owner#*:}"
if [ "$uid" = "$owner" ]; then
    err "PGDATA_OWNER must be uid:gid (numeric), got '$owner'"
    exit 2
fi
for id in "$uid" "$gid"; do
    case "$id" in
        '' | *[!0-9]*)
            err "PGDATA_OWNER must be uid:gid (numeric), got '$owner'"
            exit 2
            ;;
    esac
done

hint() {
    err "PostgreSQL refuses a data directory that its user does not own with mode 0700"
    err "(\"data directory ... has wrong ownership\" / \"has invalid permissions\"). On an NFS export with"
    err "all_squash every directory a client creates belongs to the squashed user, so prepare the directory"
    err "ON THE NFS SERVER (runbook G05), then delete this pod:"
    err "  install -d -o $uid -g $gid -m 0700 <nfs.basePath>/pgdata"
    err "  (an existing directory: chown $uid:$gid and chmod 0700), verify: stat -c '%u:%g %a' -> $uid:$gid 700"
}

want="$uid:$gid 700"
if [ ! -d "$dir" ]; then
    err "FAIL: PGDATA $dir is not a directory (is the PV mounted?), expected $want"
    hint
    exit 1
fi
if ! got="$(stat -L -c '%u:%g %a' "$dir")"; then
    err "FAIL: cannot stat PGDATA $dir, expected $want"
    hint
    exit 1
fi
if [ "$got" != "$want" ]; then
    err "FAIL: PGDATA $dir is $got, expected $want (uid:gid mode)"
    hint
    exit 1
fi
say "OK: PGDATA $dir is $want"
