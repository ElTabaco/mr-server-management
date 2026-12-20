# Backup and restore (plan 1.12; D1, AC15)

The only backup system is the owner's existing one (D1): the PostgreSQL data directory and the dumps live in the
app's folder on node-a's NFS share, and node-a's monthly per-app tar (keep 6) copies that folder. Because the tar
copies the live PostgreSQL files mid-write, a weekly CONSISTENT dump goes into the same folder; the dump is the
copy to restore from. Recommendation (open point 1 of the plan): exclude `pgdata/` from the monthly tar.

Values: [README](../README.md#postgresql-and-backup-pods) · runbook: [G10 backup + restore drill](deploy-runbook.md#g10---backup-and-restore-drill).

## Weekly dump (CronJob `mr-server-management-backup`)

Schedule `30 3 * * 0` (Sundays 03:30 UTC; `backup.schedule`), `concurrencyPolicy: Forbid`, `backoffLimit: 1`,
`startingDeadlineSeconds: 3600`, `activeDeadlineSeconds: 3600`, the pinned postgres image, uid/gid 999, role
`msm_backup` (`pg_read_all_data` + INSERT on `backup_run`), password `server-management-db/backup-password` as
`PGPASSWORD` (never on a command line). `kubernetes/chart/files/backup.sh` (ConfigMap `mr-server-management-scripts`,
mounted read-only at `/scripts`):

0. wait for PostgreSQL: `pg_isready -q -t 2` once a second, up to `PG_WAIT_SECONDS` (default 60). k3s's
   NetworkPolicy controller admits a new pod only ~0.5 s after its start and refuses the connection until then;
   when the time is up the run fails with `PostgreSQL not reachable after N s`;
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
- `restore.sh --yes DUMP` - check, then restore into `PGDATABASE` ONLY when that database is EMPTY (no user
  relation outside `pg_catalog` / `information_schema` / `pg_toast`). A non-empty target is refused with exit 1
  (host and database named, nothing changed): a drill started with the usual `PGDATABASE=msm` cannot replace the
  production data.
- `restore.sh --yes --force DUMP` - restore into a NON-EMPTY database with `pg_restore --clean --if-exists`. Only
  objects of the dump are dropped and re-created: a table of a newer migration that the dump does not know stays,
  while `schema_migrations` says the old head (the migrate initContainer then fails on `already exists`). Use it
  only when the dump and the database are on the same migration head.

With `--yes`, `restore.sh` first waits for PostgreSQL like `backup.sh` (`PG_WAIT_SECONDS`, default 60; exit 1
`PostgreSQL not reachable after N s`, nothing changed). The check-only mode never connects.
The target (host, port, database, empty or not) is printed before anything changes. Every restore runs
`--single-transaction --exit-on-error`: all or nothing. Connection from libpq env (`PGHOST`, `PGPORT`,
`PGDATABASE`, `PGUSER=msm_admin`, `PGPASSWORD` from `server-management-db/admin-password`). Exit 0 verified (and
restored), 1 corrupt dump, non-empty target without `--force` or failed restore (nothing changed), 2 usage.

### Restore Job and Argo CD

The Application has automated sync with `selfHeal`: a manual `kubectl scale` of the API is set back within
seconds, so auto-sync is suspended for the whole restore. The restore runs as the Job `kubernetes/restore-job.yaml`
(NOT part of the chart): its pods carry the three selector labels of the backup component
(`app.kubernetes.io/name`, `app.kubernetes.io/instance`, `app.kubernetes.io/component: backup`), otherwise the
postgres NetworkPolicy drops the connection; it gets `admin-password` (the backup CronJob does not), the backup
PVC read-only and the scripts ConfigMap. The Job object itself has no `app.kubernetes.io/instance` label: with
Argo CD label tracking a top-level object carrying that label and missing from Git counts as part of the
Application and is pruned (the pod is owned by the Job and never tracked). Which tracking method the cluster uses
was not checked (servers locked); the suspended auto-sync covers both.

Procedure (owner unlock of node-a for the task):

1. Suspend auto-sync: `kubectl -n argocd patch application mr-server-management --type json -p
   '[{"op":"remove","path":"/spec/syncPolicy/automated"}]'`; check `kubectl -n argocd get application
   mr-server-management -o jsonpath='{.spec.syncPolicy}'` shows no `automated`.
2. `kubectl -n server-management scale deploy/mr-server-management-api --replicas=0`; wait until no API pod is
   left.
3. Real restore: re-create the database so no object of a newer migration survives - as `msm_admin` in the
   postgres pod: `DROP DATABASE msm WITH (FORCE)`, `CREATE DATABASE msm OWNER msm_admin`, then
   `REVOKE TEMPORARY ON DATABASE msm FROM PUBLIC`. Drill: `CREATE DATABASE msm_restore_test`, then
   `REVOKE TEMPORARY ON DATABASE msm_restore_test FROM PUBLIC`. The revoke is a privilege of the database object
   (migration 0004): a dump taken without `--create` does not carry it, and the migrate initContainer does not
   run 0004 again on a restored database that is already at head (B20:d1).
4. Edit `kubernetes/restore-job.yaml`: `args` = `--yes /backup/<dump file>`, `PGDATABASE` = `msm` (real) or
   `msm_restore_test` (drill). `kubectl apply -f kubernetes/restore-job.yaml`; `kubectl -n server-management logs
   -f job/mr-server-management-restore` must end with `restored into database ...`.
5. `kubectl -n server-management delete job mr-server-management-restore`.
6. Re-enable auto-sync by re-applying the Application from Git: `VALUES_FILE=<deploy values file>
   kubernetes/apply.sh` (its `syncPolicy.automated` comes back; selfHeal scales the API back to 1). Verify
   `/health`, `inventory list hosts`, counts.
7. Audit lines pushed after the dump are missing in the database: run `inventory lock audit-reconcile` (shows the difference), then `inventory lock audit-reconcile --apply`.
8. Relock node-a alone (`server-lock relock node-a`, `check node-a` = 3).

Restore drill (G10): steps 1-2 are not needed for a scratch database; restore into `msm_restore_test`
(`PGDATABASE=msm_restore_test`, created by `msm_admin`), compare row counts per table with `msm`, drop the scratch
database.

### Storage and credential facts

- After a deleted namespace or claim, the `Retain` PV `mr-server-management-pgdata` / `-backup` is `Released`
  and does not bind again by itself: clear its `spec.claimRef.uid` (and `resourceVersion`) by hand, then the
  pre-bound claim binds it again. The data on the NFS share is untouched.
- A rotated `admin-password` in the Secret does NOT change the role in an initialised database (the image's
  entrypoint uses `POSTGRES_PASSWORD` only on the first start): `ALTER ROLE msm_admin PASSWORD ...` in the
  database first, then update the Secret. The app/grafana/backup role passwords are set by the migrate
  initContainer on every API start.

## Retention and decommission

Dumps older than the newest 14 are deleted by the job itself; tars are node-a's monthly per-app tars (keep 6). A
deleted host still exists in older dumps and tars until they age out or are purged on purpose:
[decommission](decommission.md#dumps-and-tars).
