# mr-server-management

Inventory of the homelab servers: a PostgreSQL 18 database on k3s (Argo CD), a REST API (`msm_api`) and a
Hermes `inventory` CLI (`msm_inventory`). The database is the single source of truth (D2, A1): the local SSH
config, the ssh-sudo host table, the server-lock registry, the LLM `servers.yaml` and the vault group tables are
GENERATED from it. Grafana shows read-only dashboards (separate mr-do-observer PR, D10).

This repository is public: it contains code, chart, schema and docs only, never server data (D1, D8). Real
values live in the deploy-time values file outside the repository (see [Where real values live](#where-real-values-live)).
Examples use placeholders: `192.168.x.x`, `192.168.x.0/24`, `<node-a-ip>`, `nasName.local:/volumeUSBX`,
`nfs.example.invalid`, the synthetic test network `192.0.2.0/24` and the synthetic hosts `mr-alpha-server` ...
`mr-omega-device`.

Documentation: [data model](docs/data-model.md) · [API](docs/api.md) · [CLI](docs/cli.md) ·
[lock model](docs/lock-model.md) · [population](docs/population.md) · [backup and restore](docs/backup-restore.md) ·
[decommission](docs/decommission.md) · [deploy runbook](docs/deploy-runbook.md) · [decisions](docs/decisions.md).

## Architecture

| Component | Where | What |
|---|---|---|
| PostgreSQL 18 | StatefulSet `mr-server-management-postgres` (1 replica), ns `server-management` | data dir = the root of a static NFS PV (`Retain`, hard mount), prepared on the NFS server (P2-D3); initContainer `pgdata-check` checks it before PostgreSQL starts; roles `msm_admin` (owner), `msm_app` (API), `msm_grafana` (read-only `reporting.*`), `msm_backup` (dump + `backup_run` insert) |
| API | Deployment `mr-server-management-api` (1 replica, `Recreate`) | FastAPI/uvicorn on port `8080`; initContainer `migrate` runs `python -m msm_api.migrate` |
| Backup | CronJob `mr-server-management-backup` | `pg_dump -Fc` weekly at `30 3 * * 0` UTC (Sundays), 14 dumps kept on the backup PV |
| CLI + wrappers | Hermes host | `inventory` (stdlib), `hermes/server-lock` and `hermes/server-registry` wrappers, `hermes/install.py` |
| Survey | target hosts (read-only) | `survey/host-survey.sh`, `survey/adb-survey.sh` print `msm-survey/3` lines (0.2.0: with disks) for `inventory survey-ingest` (`msm-survey/1` and `msm-survey/2` files of the scripts before 0.2.0 are refused) |

Object names are fixed (`msm.fullname`): Services `mr-server-management-api` (LoadBalancer) and
`mr-server-management-postgres` (ClusterIP, plus `mr-server-management-postgres-headless`), ConfigMap
`mr-server-management-scripts`, PVs/PVCs `mr-server-management-pgdata` and `mr-server-management-backup`,
NetworkPolicies `mr-server-management-default-deny-ingress`, `mr-server-management-api`,
`mr-server-management-postgres`. Argo CD Application `mr-server-management` in ns `argocd`, release
`mr-server-management`, ns `server-management` created by Argo (`CreateNamespace=true`, PSA `restricted`).

## Ports

| Port | Object | Reachable from |
|---|---|---|
| `8080` | API container `http` + LoadBalancer Service `mr-server-management-api` (also `/metrics`) | `networkPolicy.lanCidrs` + `service.loadBalancerSourceRanges`, ns `monitoring` (Prometheus) |
| `5432` | PostgreSQL container + ClusterIP Services `mr-server-management-postgres` / `-headless` | API pods, backup pods, `app: grafana` pods of ns `monitoring` only (NetworkPolicy); never a LoadBalancer/NodePort |

Egress is not restricted (documented decision). The LoadBalancer IP is set by `metallb.io/loadBalancerIPs`
(`service.loadBalancerIP`), `externalTrafficPolicy: Local` keeps the client address for the source ranges.

## Chart values (`kubernetes/chart/values.yaml`)

`REQUIRED` = empty in Git, set in the deploy-time values file; an empty one fails the render with
`PENDING(deploy): <key>`.

| Key | Default | Meaning |
|---|---|---|
| `api.image.repository` | `ghcr.io/eltabaco/mr-server-management-api` | API image (D9, built by `.github/workflows/image.yml`) |
| `api.image.tag` | `"0.2.2"` (pinned by the v0.2.2 release PR) | release tag `X.Y.Z` = Chart `appVersion`; never `latest` (the image helper refuses it); empty -> PENDING(deploy) |
| `api.image.digest` | `sha256:e1428894d9a5ed480ee16f89535ad5f97efd441f0e5d8eb7f3c53c4a0a204340` | registry index digest of that tag; the pod pulls `tag@digest`; empty -> PENDING(deploy) |
| `api.image.pullPolicy` | `IfNotPresent` | |
| `api.replicas` | `1` | Deployment replicas (strategy `Recreate`) |
| `api.port` | `8080` | container port, Service port, probe and scrape port; FIXED - the image binds 8080, another value fails the render |
| `api.migrateWaitSeconds` | `300` | `MSM_MIGRATE_WAIT_SECONDS` of the migrate initContainer |
| `api.logLevel` | `info` | `MSM_LOG_LEVEL` of the api container |
| `api.securityContext.runAsUser` | `10001` | image user (Dockerfile `USER 10001:10001`) |
| `api.securityContext.runAsGroup` | `10001` | image group |
| `api.resources.requests.cpu` | `50m` | |
| `api.resources.requests.memory` | `128Mi` | |
| `api.resources.limits.memory` | `512Mi` | no CPU limit |
| `postgres.image.repository` | `docker.io/library/postgres` | official image |
| `postgres.image.tag` | `18.7-trixie` | pinned tag |
| `postgres.image.digest` | `sha256:64c8b0d31e4ab6ea665e8426ea406a94bf52de3c05b3a4a8bf713704eefa9328` | multi-arch index digest (also the CI database image) |
| `postgres.image.pullPolicy` | `IfNotPresent` | |
| `postgres.database` | `msm` | `POSTGRES_DB` |
| `postgres.adminUser` | `msm_admin` | `POSTGRES_USER` (owner role; password `server-management-db/admin-password`) |
| `postgres.port` | `5432` | container + Service port |
| `postgres.securityContext.runAsUser` | `999` | the image's `postgres` user; owns PGDATA on the NFS share |
| `postgres.securityContext.runAsGroup` | `999` | |
| `postgres.terminationGracePeriodSeconds` | `60` | clean shutdown on NFS |
| `postgres.resources.requests.cpu` | `100m` | |
| `postgres.resources.requests.memory` | `256Mi` | |
| `postgres.resources.limits.memory` | `1Gi` | no CPU limit |
| `nfs.server` | `""` REQUIRED | NFS server of both static PVs (a name resolvable in the cluster, e.g. `nfs.example.invalid`) |
| `nfs.basePath` | `""` REQUIRED | export directory; `pgdata/` and `backup/` live below it |
| `nfs.mountOptions` | `nfsvers=4.1`, `hard`, `timeo=600`, `retrans=3` | `hard` is enforced, `soft` refused (D1; template + `policy_check.py`) |
| `storage.pgdata.size` | `10Gi` | PV/PVC `mr-server-management-pgdata` (ReadWriteOnce); NFS does not enforce sizes |
| `storage.backup.size` | `20Gi` | PV/PVC `mr-server-management-backup` (ReadWriteMany) |
| `service.type` | `LoadBalancer` | MetalLB, LAN only, plain HTTP; any other type fails the render; `allocateLoadBalancerNodePorts: false` (no NodePort) |
| `service.loadBalancerIP` | `""` REQUIRED | fixed MetalLB IP (`metallb.io/loadBalancerIPs`), e.g. `192.168.x.x` |
| `service.loadBalancerSourceRanges` | `[]` REQUIRED | client CIDRs, e.g. `192.168.x.0/24` |
| `service.externalTrafficPolicy` | `Local` | keeps the client source address |
| `networkPolicy.lanCidrs` | `[]` REQUIRED | CIDRs allowed to the API pod on 8080 (default-deny ingress otherwise) |
| `networkPolicy.monitoringNamespace` | `monitoring` | Prometheus scrape + Grafana DB access |
| `networkPolicy.scrapePodLabels.app` | `prometheus` | pod labels (`scrapePodLabels`) of the namespace allowed to the API port; an empty map admits every pod of the namespace |
| `backup.schedule` | `30 3 * * 0` | weekly (Sunday) CronJob schedule (cluster time zone, UTC) |
| `backup.keep` | `14` | dumps kept (`KEEP` of `backup.sh`; an invalid value deletes nothing and fails) |
| `secrets.database` | `server-management-db` | Secret name (keys below) |
| `secrets.api` | `server-management-api` | Secret name (keys below) |

Persistent volumes keep `helm.sh/resource-policy: keep` and `argocd.argoproj.io/sync-options:
Prune=false,Delete=false`; the PVs use reclaim policy `Retain`.

## Secrets (names only; values never in Git)

| Secret / key | Used by | Meaning |
|---|---|---|
| `server-management-db/admin-password` | PostgreSQL (`POSTGRES_PASSWORD`), `migrate` initContainer (`MSM_DB_ADMIN_PASSWORD`) | owner role `msm_admin`; never in the `api` container (`policy_check.py`) |
| `server-management-db/app-password` | `migrate` + `api` (`MSM_DB_APP_PASSWORD`) | role `msm_app` |
| `server-management-db/grafana-password` | `migrate` (`MSM_DB_GRAFANA_PASSWORD`) | role `msm_grafana`; the same value goes to ns `monitoring` as `server-inventory-grafana-db/password` (D10) |
| `server-management-db/backup-password` | `migrate` (`MSM_DB_BACKUP_PASSWORD`), backup CronJob (`PGPASSWORD`) | role `msm_backup` |
| `server-management-api/rw-token` | `api` (`MSM_API_RW_TOKEN`) | bearer token for every method, >= 32 characters |
| `server-management-api/ro-token` | `api` (`MSM_API_RO_TOKEN`) | bearer token for GET/HEAD only, >= 32 characters, differs from rw |

Created at deploy time (G07) from the Hermes secret store over SSH stdin (`--from-file=<key>=/dev/stdin`). On
the Hermes side the CLI reads the rw token as `SERVER_MANAGEMENT_API_TOKEN` (secret store name).

## Volumes and paths

| Path | Container | Volume |
|---|---|---|
| `/var/lib/postgresql/18/docker` | `postgres` (read-write), `pgdata-check` (read-only) | `PGDATA` = the ROOT of PVC `mr-server-management-pgdata` (NFS `<nfs.basePath>/pgdata`); no subPath, nothing mounted above it, so the image entrypoint creates no directory (P2-D3) |
| `/var/run/postgresql` | `postgres` | emptyDir 16Mi (socket) |
| `/tmp` | `postgres` (emptyDir 256Mi), `api` + `migrate` (64Mi), `backup` (64Mi) | read-only root filesystems everywhere |
| `/dev/shm` | `postgres` | emptyDir, `medium: Memory`, 256Mi |
| `/backup` | `backup` | PVC `mr-server-management-backup` (NFS `<nfs.basePath>/backup`); dumps `msm-YYYYMMDDTHHMMSSZ.dump` + `.sha256` |
| `/scripts` | `backup` | ConfigMap `mr-server-management-scripts` (`backup.sh`, `restore.sh`), read-only |
| `/app` | API image | the paths of `docker/app-modules.txt` (`msm_api`, the listed `msm_inventory` modules, `migrations/`), root-owned |
| `/opt/venv` | API image | hash-pinned runtime requirements, no pip |

NFS directories (created at G05 ON THE NFS SERVER, never from a pod): `<nfs.basePath>` 0750, `pgdata/` 999:999
0700, `backup/` 999:999 0750, `deploy/` 0750 (the backed-up copy of the deploy-time values file). The export
squashes every client (`all_squash`): a directory a pod creates belongs to the squashed user, and PostgreSQL
refuses a data directory it does not own. So `pgdata/` is prepared server-side and stays empty until the first
start (`install -d -o 999 -g 999 -m 0700 <nfs.basePath>/pgdata`, check `stat -c '%u:%g %a'` -> `999:999 700`).
The initContainer `pgdata-check` (`kubernetes/chart/files/pgdata-check.sh`, postgres image, uid 999, PV
read-only) stops the pod with `pgdata-check: FAIL: PGDATA ... is <uid:gid mode>, expected 999:999 700` and the fix
when the directory is wrong (exit 1; 2 = bad settings); `kubectl logs <pod> -c pgdata-check` shows it. Files
inside the directory show as squashed-user owned; PostgreSQL accepts that (it checks the directory only).

## UID / GID

| Who | UID:GID |
|---|---|
| API image user `msm` (`api`, `migrate`) | `10001:10001` (no home, `nologin`) |
| PostgreSQL pod (`postgres`, `pgdata-check`) and backup pods | `999:999` (the postgres image's user; also the owner of `<nfs.basePath>/pgdata` on the NFS server). No `fsGroup`: kubelet does not change NFS ownership |

All pods: `runAsNonRoot`, `seccompProfile: RuntimeDefault`, `allowPrivilegeEscalation: false`, capabilities
drop `ALL`, `readOnlyRootFilesystem: true`.

## Environment variables

### API container (`python -m msm_api.main`, port 8080)

| Variable | Default | Meaning |
|---|---|---|
| `MSM_DB_HOST` | required | PostgreSQL host (chart: `mr-server-management-postgres`) |
| `MSM_DB_PORT` | `5432` | PostgreSQL port |
| `MSM_DB_NAME` | `msm` | database name |
| `MSM_DB_APP_USER` | `msm_app` | least-privilege application role |
| `MSM_DB_APP_PASSWORD` | unset | its password (Secret) |
| `MSM_API_RW_TOKEN` | required | bearer token for every method (>= 32 characters) |
| `MSM_API_RO_TOKEN` | required | bearer token for GET/HEAD only (>= 32 characters, differs from the rw token) |
| `MSM_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error`, `critical` |
| `MSM_API_MAX_BODY_BYTES` | `8388608` (8 MiB) | larger request bodies get 413; checked before the body is read, after the token |

`/v1/*` checks the token from the headers before any body byte is read (401/403), then the size cap (413).
`/livez` (liveness) and `/health` (readiness, database reachable), `/metrics` (Prometheus, cached 10 s,
unauthenticated: group names, UNLOCKED count, last backup time), `/docs` and `/openapi.json` need no token.
`/docs` loads its JS/CSS from a CDN (FastAPI default). Pod annotations `prometheus.io/scrape: "true"`,
`prometheus.io/port: "8080"`, `prometheus.io/path: /metrics` (no Prometheus Operator).

### `migrate` initContainer (`python -m msm_api.migrate`)

| Variable | Default | Meaning |
|---|---|---|
| `MSM_DB_HOST`, `MSM_DB_PORT`, `MSM_DB_NAME` | required, `5432`, `msm` | as above |
| `MSM_DB_ADMIN_USER` | required | owner role (`msm_admin`) |
| `MSM_DB_ADMIN_PASSWORD` | required | its password (Secret); `PGPASSFILE` works too |
| `MSM_MIGRATIONS_DIR` | required (image: `/app/migrations`) | versioned SQL migrations `0001`-`0007` (0007, 0.2.1: view `reporting.os`, one row per host with `os_name`/`os_version`/`kernel`/`arch`; 0006, 0.2.0: table `disk`, required facts `disk>=1` + `storage.size_bytes` for `server`/`nas`, views `reporting.hardware`/`disks`/`storage`; 0005: `hardware.cpu_threads` + the survey `cpu_cores` move, CamelCase path words in the secret guard; needs an API image that contains it) |
| `MSM_DB_APP_PASSWORD`, `MSM_DB_GRAFANA_PASSWORD`, `MSM_DB_BACKUP_PASSWORD` | unset | set the role passwords of `msm_app`, `msm_grafana`, `msm_backup` |
| `MSM_MIGRATE_WAIT_SECONDS` | `300` | wait for the database and the advisory lock (finite, >= 0; 5 s backoff) |

Image ENV: `PATH=/opt/venv/bin:$PATH`, `PYTHONDONTWRITEBYTECODE=1`, `PYTHONUNBUFFERED=1`,
`MSM_MIGRATIONS_DIR=/app/migrations`; build stage only: `PIP_DISABLE_PIP_VERSION_CHECK=1`,
`PIP_NO_CACHE_DIR=1`. No build args (`ARG`). `HEALTHCHECK` calls `http://127.0.0.1:8080/livez` (outside
Kubernetes; in the cluster the probes rule).

### PostgreSQL and backup pods

| Variable | Value | Meaning |
|---|---|---|
| `POSTGRES_USER` | `msm_admin` | owner role created by the image entrypoint |
| `POSTGRES_DB` | `msm` | database |
| `POSTGRES_PASSWORD` | Secret `server-management-db/admin-password` | |
| `PGDATA` | `/var/lib/postgresql/18/docker` | data directory = mount point of the NFS PV root (`postgres` and `pgdata-check`) |
| `PGDATA_OWNER` | `999:999` (`postgres.securityContext.runAsUser`:`runAsGroup`) | `pgdata-check` only: expected numeric owner of PGDATA; the mode must be `700` |
| `PGHOST`, `PGPORT`, `PGDATABASE`, `PGUSER` | `mr-server-management-postgres`, `5432`, `msm`, `msm_backup` | libpq connection of `backup.sh` / `restore.sh` |
| `PGPASSWORD` | Secret `server-management-db/backup-password` | never on a command line |
| `PGCONNECT_TIMEOUT` | `15` | an unreachable database fails the run in seconds |
| `BACKUP_DIR` | `/backup` | dump directory of `backup.sh` |
| `KEEP` | `14` (`backup.keep`) | dumps kept, integer >= 1 |
| `PG_WAIT_SECONDS` | `60` (script default, not set by the chart) | `backup.sh` / `restore.sh --yes`: wait up to this many seconds for PostgreSQL (`pg_isready -t 2` once a second) before the first connection, integer >= 1; then exit 1 with `PostgreSQL not reachable after N s` (the NetworkPolicy admits a new pod only ~0.5 s after its start) |
| `HOME` | `/tmp` | writable home on the read-only root filesystem |

Backup CronJob: `concurrencyPolicy: Forbid`, `backoffLimit: 1`, `startingDeadlineSeconds: 3600`,
`activeDeadlineSeconds: 3600`, 3 successful / 3 failed jobs kept. Steps and restore: [docs/backup-restore.md](docs/backup-restore.md).
The restore Job `kubernetes/restore-job.yaml` (not in the chart, applied by hand while Argo CD auto-sync is
suspended) uses the same image and contexts with `PGUSER=msm_admin`, `PGPASSWORD` from
`server-management-db/admin-password`, `PGDATABASE=msm_restore_test` (drill default) and the backup PVC read-only.

### CLI `inventory` and wrappers (Hermes host)

| Variable | Default | Meaning |
|---|---|---|
| `MSM_CONFIG` | none (the installed launcher sets it) | JSON config file, format below |
| `SERVER_MANAGEMENT_API_URL` | config `api_url` | `http(s)://host[:port]` of the API; none -> exit 2 (no default URL) |
| `SERVER_MANAGEMENT_API_TOKEN` | config `token_helper` | rw bearer token; never printed, logged or put in an error |
| `SERVER_LOCK_DIR` | unset | test/CI only: directory of a server-lock registry copy (the stub core has no default) |
| `SERVER_REGISTRY` | unset | test/CI only: path of a `servers.yaml` copy for the server-registry core |
| `MSM_SERVER_LOCK_REEXEC`, `MSM_SERVER_REGISTRY_REEXEC` | unset | internal markers of the wrappers' one re-exec into the install venv; never set by hand |

`MSM_CONFIG` JSON keys (all optional, unknown keys refused, no default paths in code): `api_url`; `state_dir`
(absolute; offline cache, backups, relock queue, audit cursor, `pending-purge.json`, `generated.json`);
`paths` = {`ssh_config`, `ssh_sudo`, `lock_dir`, `llm_registry`, `server_groups`} (absolute paths of the 5
generated artifacts); `allow_live_write` (boolean, default `false`; `true` only from G14 step 5);
`token_helper` (absolute path of `hermes_secrets.py`, run as `<python> HELPER get <name>`); `pre_switch_dir`
(the G14 pre-switch copy; `null` once the copy is dropped). Commands: [docs/cli.md](docs/cli.md).

Installer: `hermes/install.py --prefix P --config C --lib L --pre-switch DIR [--dry-run]`, `--pre-switch-copy DIR
--config C --server-lock PATH --server-registry PATH`, `--rollback --pre-switch DIR --config C --prefix P
--hermes-bin H [--authorization TEXT]` (unswitch), `--drop-pre-switch DIR [--config C]` (with `--config`:
`pre_switch_dir` is set to `null`; an already removed DIR then only clears the stale value), and after the final
switch `--upgrade-lib --prefix P --config C --lib L --server-lock T --server-registry R [--dry-run]`: the
post-switch library upgrade without `--pre-switch` - refused (exit 3) unless T and R are the installed wrappers
with their cores next to them; P, C and L must be the INSTALLED values (both sibling `*.msm.json` name C and L,
their venv python lies under P - else exit 3, nothing changed); rewrites venv, launcher and sibling configs
first, keeps the old library in `L-backup-<UTC>/` (0700; backups are never pruned - remove old ones by hand),
swaps it in by one atomic directory exchange under the lock-dir flock, and puts the old library back (exit 3)
when the installed `inventory --help` fails or `server-lock check` then answers differently. The lock-sync cron
job (G14 step 6, every 15 min, no agent) has the fixed name `msm-lock-sync`. Pre-switch copy:
`/opt/data/server-management/pre-switch/<UTC>/` (0700, files 0600, `manifest.json`).

### Test guard (never export)

`MSM_FORBID_LIVE`, `MSM_RUN_TOOL_CHILD`, `MSM_EXTRA_LIVE_PATHS`, a `PYTHONPATH` with `tests/guard_site`,
`LD_LIBRARY_PATH`, `PYTHONHOME`, `PYTHONSTARTUP`: the test runner sets the guard env per child process only. Never
export them in a shell, profile or `.env`: every later `ssh` runs the server-lock `Match exec` guard, which
fails OPEN on any exit other than 3. `env | grep -cE '^(MSM_FORBID_LIVE|MSM_RUN_TOOL_CHILD|MSM_EXTRA_LIVE_PATHS|PYTHONPATH|LD_LIBRARY_PATH|PYTHONHOME|PYTHONSTARTUP)='`
must print 0; the test session fails when it inherits them.

### Development and tests

| Variable | Default | Meaning |
|---|---|---|
| `MSM_PG_ROOT` | `${XDG_CACHE_HOME:-$HOME/.cache}/msm/pg18` | extraction root of `scripts/dev-postgres.sh` (outside the repo) |
| `PG_BIN` | unset | PostgreSQL bin dir; the tests start a throwaway cluster from it (`dev-postgres.sh env` prints it) |
| `MSM_TEST_DSN` | unset | use this server instead (CI); a password in it is moved into a 0600 passfile, never printed |
| `MSM_ALLOW_NO_PG` | unset | `1` skips the PostgreSQL tests explicitly; without PG and without it the session fails |
| `MSM_CLI_PYTHON` | the test interpreter | interpreter of the CLI subprocess tests (e.g. `/usr/bin/python3`); unset in CI |
| `CI` | unset | set by GitHub: a missing helm / shellcheck / hadolint / PG client FAILS the tests instead of skipping |
| `SHELLCHECK` | `shellcheck` on PATH | shellcheck binary for the script tests and `validate.sh` |
| `HADOLINT` | `hadolint` on PATH | hadolint binary |
| `HELM` | `helm` on PATH | helm binary of the chart tests |

### `scripts/validate.sh`

| Variable | Default | Meaning |
|---|---|---|
| `K8S_VERSION` | `1.37.2` | kubeconform schema version (the cluster's) |
| `PROD_VALUES` | unset (skipped) | the deploy-time values file; rendered as `values.yaml` + `PROD_VALUES` |
| `STRICT` | `0` | `1`: the production values must render without any PENDING (before a deploy) |
| `PYTHON` | `python3` | interpreter with PyYAML |
| `SHELLCHECK`, `HADOLINT` | on PATH | linters (missing: WARN locally, FAIL in CI) |
| `LEAK_DENYLIST` | unset | local leak-guard denylist; set = the tree is scanned (never in CI) |
| `MSM_DB_HOST`, `MSM_DB_ADMIN_USER` (+ `MSM_DB_PORT`, `MSM_DB_NAME`, `MSM_DB_ADMIN_PASSWORD` / `PGPASSFILE`) | unset | a FRESH database for the image-layout smoke |

Steps (one PASS/WARN/FAIL/SKIP line each): helm lint, PENDING key set, test render, production render,
`apply.sh --print` valuesObject == `-f` render, kubeconform (+ Argo CD CRD), `policy_check.py`, hadolint,
image-layout smoke, bash -n + shellcheck, python compile + ruff, yamllint, actionlint, `check-no-secrets.sh`,
`check-no-real-values.sh`, leak guard, `check-readme-values.py`. Exit 1 on any FAIL, 2 when helm/kubeconform/
PyYAML are missing.

### `scripts/image-layout-smoke.sh WORKDIR`

`MSM_DB_HOST`, `MSM_DB_ADMIN_USER` (required), `MSM_DB_PORT`, `MSM_DB_NAME`, `MSM_DB_ADMIN_PASSWORD` or
`PGPASSFILE`; `MSM_SMOKE_PYTHON` (`python3`, with `requirements/api.lock` installed), `MSM_SMOKE_LIST`
(`docker/app-modules.txt`), `MSM_SMOKE_SNAPSHOT` (`tests/fixtures/synthetic/expected_snapshot.json`).

### `scripts/image-version.sh` (CI image tags)

| Variable | Default | Meaning |
|---|---|---|
| `MSM_IMAGE` | `ghcr.io/eltabaco/mr-server-management-api` | image name |
| `MSM_REGISTRY_URL` | `https://ghcr.io` | registry (https only; plain http only for `127.0.0.1` / `localhost` tests) |
| `MSM_REGISTRY_USER` | `token` | registry user (CI: `github.actor`) |
| `MSM_REGISTRY_TOKEN` | unset | registry credential (CI: `GITHUB_TOKEN`); sent on curl's stdin, never in argv; `"`, `\`, line breaks refused |
| `GITHUB_REF_TYPE`, `GITHUB_REF_NAME` | from the checkout | set by GitHub Actions; a tag push must name a release tag on HEAD |

Output `version=`, `tags=`, `push=`: tag `vX.Y.Z` on HEAD -> `X.Y.Z` (only after the registry answered 404:
a released version is never overwritten), untagged `main` -> `main-<sha12>` + `sha-<sha12>`, anything else ->
`sha-<sha12>` with `push=false`. Never `latest`; a dirty tree is refused.

### `kubernetes/apply.sh` and survey scripts

`VALUES_FILE` (REQUIRED, no default): the deploy-time values file. `survey/host-survey.sh [NAME]` (run as
`ssh HOST sh -s -- NAME < survey/host-survey.sh`) labels every line with the inventory NAME (default `uname -n`)
and reports `uname -n` as `device_hostname` for the identity check of `survey-ingest` (every address of an
interface in `addrs`); `survey/adb-survey.sh SERIAL [NAME]` reports `getprop net.hostname`, else `settings get
global device_name`, as `device_hostname`, and `cpu_threads`; it reads `XDG_DATA_HOME`
(default `$HOME/.local/share`) only to detect rootless podman storage, and `MSM_SURVEY_ROOT` (tests only,
unset on a host) as the prefix of the `/proc`, `/sys` and `/etc` files it reads; both survey scripts change
nothing on the host. Survey facts (P2-D7): `hardware.cpu_cores` physical cores, `hardware.cpu_threads` logical
CPUs, `os.os_name` the distro name only, Lenovo `hardware.model` = `<product_version> (<product_name>)`. Disks
(0.2.0, P2-D8): host-survey.sh runs `lsblk -J -b -d -e 1,7 -o NAME,TYPE,SIZE,ROTA,RM,TRAN,MODEL` (one `lsblk`
line), else reads `/sys/block` (one `disk` line per device, under `MSM_SURVEY_ROOT` in tests); adb-survey.sh
runs `df -k /data /system /cache`, `cat /proc/mounts` and reads `/sys/block/mmcblk0/size` and
`/sys/block/mmcblk0/device/type` (all read-only). RAM / Disk text in `Server-Groups.md` and `inventory list
hosts`: see [docs/data-model.md](docs/data-model.md#ram-and-disks-0006-p2-d8).

## Where real values live

The deploy-time values file is NOT in Git (B18-D1). Recommended location on the Hermes host:
`/opt/data/server-management/deploy/values-production.yaml`, mode 0600; a backed-up copy goes into the
`deploy/` folder of the app's NFS directory (covered by the monthly per-app tar). It must set every REQUIRED key:

```yaml
nfs:
  server: nasName.local          # placeholder - the cluster-resolvable NFS server
  basePath: /volumeUSBX/server-management
service:
  loadBalancerIP: 192.168.x.x    # a free MetalLB IP confirmed by the owner (G04)
  loadBalancerSourceRanges:
    - 192.168.x.0/24
networkPolicy:
  lanCidrs:
    - 192.168.x.0/24
```

`VALUES_FILE=<file> kubernetes/apply.sh --print | --diff | (apply)` checks the required keys, embeds the file as
`spec.source.helm.valuesObject` of the Argo CD Application and applies it (server dry-run first). Before a
deploy: `PROD_VALUES=<file> STRICT=1 scripts/validate.sh` (0 PENDING). `api.image.tag` / `api.image.digest`
are pinned in Git by the G02 PR. The local leak guard keeps the real NFS directory, host names and addresses
out of every commit.

## CI

- Every action is pinned to a full commit SHA with its version tag as a comment (`tests/test_workflows.py`
  fails on a tag-only `uses:`).
- `.github/workflows/validate.yml`: Python 3.13 + 3.14; helm v4.3.1, kubeconform v0.8.0, hadolint v2.16.1,
  actionlint 1.7.12, each checked against a sha256 pinned in the workflow `env` (`*_SHA256`); yamllint 1.38.0 and
  shellcheck-py 0.11.0.1 from the hashed `requirements/ci-tools.lock`; PostgreSQL 18 clients (PGDG); PostgreSQL
  from the chart's image digest with a per-run password, readiness probed over TCP; full test suite +
  `scripts/validate.sh` (Argo CD CRD schema from a pinned CRDs-catalog commit).
- `.github/workflows/check-secrets.yml`: `check-no-secrets.sh` + `check-no-real-values.sh`.
- `.github/workflows/image.yml`: tags from `scripts/image-version.sh`. Job `build` (pull requests): build only,
  read-only token. Job `publish` (push to `main` or a release tag `vX.Y.Z` on main): the only job with
  `packages: write`, pushes to GHCR; digest in the step summary.

## Development

```bash
python3 -m venv .venv                                  # or any venv outside the repo
.venv/bin/pip install --require-hashes -r requirements/dev.lock
scripts/dev-postgres.sh install                        # pinned PostgreSQL 18 .debs, no root/docker/apt
eval "$(scripts/dev-postgres.sh env)"                  # exports PG_BIN only
.venv/bin/python -m pytest -q                          # src/ via pyproject, no PYTHONPATH
.venv/bin/ruff check . && .venv/bin/ruff format --check .
scripts/validate.sh                                    # chart, policy, linters, guards, README values
```

Requirements: `requirements/api.txt` (service), `requirements/cli-yaml.txt` (optional PyYAML for the LLM
registry), `requirements/dev.txt` (tests + lint). Each has a hashed lock (`*.lock`, all transitive
dependencies, `pip install --require-hashes`), generated with
`pip-compile --generate-hashes --allow-unsafe --strip-extras --no-header --annotation-style=line -o X.lock X.txt`
under Python 3.14; regenerate the lock whenever a `.txt` pin changes (a test compares both).

Checks: `scripts/policy_check.py RENDER.yaml` (pinned images, PSA restricted, Retain + hard NFS, LB rules,
PostgreSQL ClusterIP only, component selectors, default-deny, no admin secret in the api container),
`scripts/check-no-secrets.sh [root]`, `scripts/check-no-real-values.sh [root]`,
`scripts/check-readme-values.py [--render FILE]` (this README documents every value: values keys, environment
variables, ports, paths, Secret keys, UID/GID, schedules).

### Local leak guard (owner machines only)

`scripts/leak-guard.py` keeps real names out of this public repo. `build --from <sources> --out FILE` creates a
local denylist (0600, in a 0700 directory outside any work tree) plus a `.seal` (term count + sha256); a local
`*.terms` source adds literal terms no live file carries (the NFS export directory). `scan` fails closed on a
missing, empty or changed-since-seal denylist. `install-hooks --repo . --denylist FILE` installs pre-commit,
commit-msg and pre-push hooks that run a pinned copy of the guard stored next to the denylist; it refuses when
`core.hooksPath` is set and refuses to replace a foreign hook without `--force` (a `<hook>.pre-leak-guard`
backup is kept). Re-run `install-hooks` after changing the guard. Not covered: `--no-verify`, git notes, web
edits; CI runs `scripts/check-no-real-values.sh` (generic patterns only).

## Caveats (accepted decisions)

- No break-glass (D3): unlock needs the API; while the cluster or the API is down no host can be unlocked.
  Relock always works locally and is synced later ([lock model](docs/lock-model.md)).
- The initial import sets `entity_type = server` for every host (no source carries a type); the real type is
  set during population, `inventory gaps` lists the missing facts until then.
- `--replace` import (G12 retry) drops every DB-only fact (hardware, OS, services, provenance, events) and the
  group doc links: export first ([deploy runbook](docs/deploy-runbook.md)).
- Aliases change only through `POST /v1/hosts/{name}/rename` (rename an alias; adding or dropping one has no API
  path, B7-N2); PUT/PATCH refuse alias changes (422 `use-rename`).
- Force delete scrubs the host's names only in rows written while the name was the host's ([decommission](docs/decommission.md)).
- `/metrics` is unauthenticated and publishes group names, the UNLOCKED count and the last backup time.
- The monthly per-app tar copies the live PostgreSQL files mid-write; the consistent copy is the weekly dump.
