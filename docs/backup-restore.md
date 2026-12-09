# Backup and restore (plan 1.12; D1, AC15)

The only backup system is the owner's existing one (D1): the PostgreSQL data directory and the dumps live in the
app's folder on node-a's NFS share, and node-a's monthly per-app tar (keep 6) copies that folder. Because the tar
copies the live PostgreSQL files mid-write, a nightly CONSISTENT dump goes into the same folder; the dump is the
copy to restore from. Recommendation (open point 1 of the plan): exclude `pgdata/` from the monthly tar.

Values: [README](../README.md#postgresql-and-backup-pods) · runbook: [G10 backup + restore drill](deploy-runbook.md#g10---backup-and-restore-drill).

## Nightly dump (CronJob `mr-server-management-backup`)

Schedule `30 3 * * *` (`backup.schedule`), `concurrencyPolicy: Forbid`, `backoffLimit: 1`,
`startingDeadlineSeconds: 3600`, `activeDeadlineSeconds: 3600`, the pinned postgres image, uid/gid 999, role
`msm_backup` (`pg_read_all_data` + INSERT on `backup_run`), password `server-management-db/backup-password` as
`PGPASSWORD` (never on a command line). `kubernetes/chart/files/backup.sh` (ConfigMap `mr-server-management-scripts`,
mounted read-only at `/scripts`):

1. `pg_dump -Fc` -> `/backup/msm-<UTC>.dump.part` (umask 077);
2. `pg_restore --list` of the part (a readable archive);
3. `msm-<UTC>.dump.sha256` (sha256sum format);
4. rename to `msm-YYYYMMDDTHHMMSSZ.dump`;
5. keep the newest `KEEP` (`backup.keep`, default 14) files whose names match exactly
   `^msm-[0-9]{8}T[0-9]{6}Z\.dump$` (and their `.sha256`); nothing else is ever deleted; an invalid `KEEP` deletes
   nothing and fails the run before any dump;
6. INSERT one `backup_run` row (`status ok`, file name, size, sha256).

Any failure: the run's own `.part` is removed, a `backup_run` row with `status failed` is inserted (best effort),
exit 1 (the Job fails; `msm_last_backup_success_timestamp_seconds` in `/metrics` and `reporting.backup_runs` show
it).

## Restore

`kubernetes/chart/files/restore.sh` (same ConfigMap):

- `restore.sh DUMP` - check only: the `.sha256` next to DUMP matches and `pg_restore` can read the archive.
- `restore.sh --yes DUMP` - check, then `pg_restore --clean --if-exists --single-transaction --exit-on-error` into
  `PGDATABASE`: every object of the dump is dropped and re-created, all or nothing.

Connection from libpq env (`PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER=msm_admin`, `PGPASSWORD` from
`server-management-db/admin-password`). Exit 0 verified (and restored), 1 corrupt dump or failed restore
(nothing changed), 2 usage.

Procedure (owner unlock of node-a for the task; Argo CD self-heal reverts a manual scale, so suspend auto-sync
first and restore it at the end):

1. Suspend Argo CD auto-sync of `mr-server-management`; scale `deploy/mr-server-management-api` to 0.
2. Run a throwaway pod with the postgres image (uid 999, PSA restricted), the backup PVC and the scripts
   ConfigMap, env from the admin Secret; `bash /scripts/restore.sh /backup/<dump>` (check), then with `--yes`.
3. Scale the API back to 1, re-enable auto-sync; verify `/health`, `inventory list hosts`, counts.
4. Delete the throwaway pod; relock node-a alone (`server-lock relock node-a`, `check node-a` = 3).

Restore drill (G10): restore into a scratch database `msm_restore_test` (`PGDATABASE=msm_restore_test`, created
by `msm_admin`), compare row counts per table with `msm`, drop the scratch database.

## Retention and decommission

Dumps older than the newest 14 are deleted by the job itself; tars are node-a's monthly per-app tars (keep 6). A
deleted host still exists in older dumps and tars until they age out or are purged on purpose:
[decommission](decommission.md#dumps-and-tars).
