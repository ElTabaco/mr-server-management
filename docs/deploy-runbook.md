# Deploy runbook (plan section 3: Phase 2 gates G01-G20; D3, D4, D12, D13, A1-A3, c2-e4, c3-a1)

Phase 2 is run by the orchestrator and the OWNER, never by the swarm. Every owner server is LOCKED by default:
one host is unlocked at a time with the owner's verbatim text, each unlock window ends with a relock run ALONE,
then `server-lock check <host>` = 3. node-a is unlocked only for the deploy window G03-G10. Before ANY step: the
test-guard env check prints 0 ([CLI](cli.md#never-export-the-test-guard-env-c3-e1)).

Values: [README](../README.md) · locks: [lock model](lock-model.md) · data: [data model](data-model.md) ·
backups: [backup and restore](backup-restore.md) · removal: [decommission](decommission.md) · population:
[population](population.md).

Suggested G03 unlock text: *"unlock node-a for task server-management-deploy: create NFS dirs + values file under the
app's NFS directory, check the NFS export options, create k8s Secrets, apply the Argo Application, verify
pods/PVCs/NetworkPolicy/backup/restore, relock at end"*.

### G01 - Merge the main PR

Leak scan of the whole push range (`leak-guard.py scan --rev-range origin/main..HEAD`) = 0 hits; CI green
(validate 3.13 + 3.14, check-secrets, image build); reviews done. Merge (D13: the orchestrator may merge); verify
the API says `merged` and the feature commit is an ancestor of `origin/main`.

### G02 - First release and image pin

Tag `v0.1.0` on main -> `image.yml` pushes `ghcr.io/eltabaco/mr-server-management-api:0.1.0`. **OWNER** sets the
GHCR package public (D9; the chart has no pull-secret value). Pin PR: `api.image.tag: "0.1.0"` and `api.image.digest`
from the step summary; CI green, leak scan, merge.

Cross-check the digest before the pin PR: an ANONYMOUS `HEAD /v2/eltabaco/mr-server-management-api/manifests/0.1.0`
(OCI index accept header, pull token from `https://ghcr.io/token`) returns it as `Docker-Content-Digest`, and an
anonymous pull of that digest works (the package is public). A failed or retried release never reuses a tag:
`image-version.sh` refuses an existing version, so the retry is `v0.1.1` (and the pin follows it).

### G03 - Unlock node-a

**OWNER** unlocks node-a (task `server-management-deploy`) with the CURRENT server-lock (before the switch the
original tool).

### G04 - Free LoadBalancer IP

LB Service list + TCP sweep + `ip neigh` - never ping (MetalLB VIPs do not answer ICMP). **OWNER** confirms the
IP.

### G05 - NFS directories and probe

Read the share's export line and report `root_squash` / `all_squash` / `anonuid`. Create the directories ON THE
NFS SERVER (node-a), never from a pod - with `all_squash` every directory a client creates belongs to the squashed
user, and PostgreSQL refuses a data directory it does not own (`data directory ... has wrong ownership`, P2-D3):

```sh
install -d -m 0750 <nfs.basePath>
install -d -o 999 -g 999 -m 0700 <nfs.basePath>/pgdata
install -d -o 999 -g 999 -m 0750 <nfs.basePath>/backup
install -d -m 0750 <nfs.basePath>/deploy
stat -c '%u:%g %a %n' <nfs.basePath>/pgdata <nfs.basePath>/backup   # expect 999:999 700 and 999:999 750
```

`pgdata/` stays EMPTY: it is the data directory itself. The chart mounts the PV `<nfs.basePath>/pgdata` as
`PGDATA=/var/lib/postgresql/18/docker` (no subPath, nothing mounted above it), so the image entrypoint creates no
directory and initdb fills the prepared one. Before PostgreSQL starts, the initContainer `pgdata-check` (uid 999,
PV read-only) runs `stat -c '%u:%g %a'` on PGDATA and stops the pod with `pgdata-check: FAIL: PGDATA ... is
<uid:gid mode>, expected 999:999 700` plus the fix when the directory is wrong (`kubectl logs <pod> -c
pgdata-check`). Fix it on the server (`chown 999:999` + `chmod 0700` of `<nfs.basePath>/pgdata`), then delete the
pod. Files PostgreSQL creates inside show as squashed-user owned; PostgreSQL accepts that (it checks only the
directory's owner and mode).

Probe in a throwaway PSA-restricted namespace with the chart's own PV/PVC templates (`fullnameOverride`, a
`probe/` base with its own server-prepared `pgdata/` 999:999 0700): a pod with uid 999 runs `stat -c '%u:%g %a'`
on the mounted pgdata root (expect `999:999 700`) and `initdb -D` on that mount root (a directory initdb would
create itself fails under `all_squash`), then removes the probe; delete the namespace, the test PVs and the
server-side `probe/` directory. Confirm that node-a's monthly per-app tar covers the directory. Any mismatch ->
stop.

### G06 - Deploy-time values file

Write the deploy-time values file (all REQUIRED keys, [README](../README.md#where-real-values-live)) outside the
repository, mode 0600, plus its backed-up copy in `deploy/`. `PROD_VALUES=<file> STRICT=1 scripts/validate.sh` on
main -> 0 PENDING, 0 FAIL.

### G07 - Secrets

The Secrets need ns `server-management` before Argo CD exists for the app (G08 creates the Application). Create the
namespace FIRST, with exactly the `managedNamespaceMetadata` labels of
[kubernetes/application.yaml](../kubernetes/application.yaml) (Pod Security `restricted` from the first second),
by server-side apply: Argo CD (`CreateNamespace=true`) then adopts the existing namespace. Argo CD's docs require
the metadata of a namespace it adopts to be server-side applied, otherwise it may remove existing labels - so no
client-side `kubectl apply`, no `kubectl create namespace` + `kubectl label`. The manifest goes over SSH stdin to
`kubectl apply --server-side -f -`; a label change in application.yaml must be made here too
(`tests/test_docs_links.py` compares both):

```yaml
apiVersion: v1
kind: Namespace
metadata:
  name: server-management
  labels:
    app.kubernetes.io/part-of: mr-server-management
    pod-security.kubernetes.io/enforce: restricted
    pod-security.kubernetes.io/enforce-version: latest
    pod-security.kubernetes.io/warn: restricted
    pod-security.kubernetes.io/audit: restricted
```

Check: `kubectl get namespace server-management --show-labels` shows these five labels plus the automatic
`kubernetes.io/metadata.name`, nothing else.

Then generate the database passwords (admin, app, grafana, backup) and the API tokens (rw, ro; >= 32 characters)
in the Hermes secret store (`hermes_secrets.set_secret`). Create `server-management-db` and
`server-management-api` in ns `server-management` and `server-inventory-grafana-db` (key `password` = the grafana
password) in ns `monitoring`, each value over SSH stdin with `--from-file=<key>=/dev/stdin`. Verify key names and
lengths only, never print values.

### G08 - Apply (deploy gate)

Deploy gate (k8s-deployment-operations rule 9): PR merged, main pulled, `STRICT=1` validation on main, LB IP still
free, Application/PVs absent, namespace `server-management` present only as created in G07 (its five labels, the
Secrets, no other objects). Present the apply command, the objects Argo CD creates, the impact and the rollback;
**OWNER go**. `VALUES_FILE=<file> kubernetes/apply.sh --diff`, then `kubernetes/apply.sh`. Verify: Synced + Healthy
at the merge SHA, PVCs Bound, 0 restarts, migrations at head, the api container has no admin secret.

Then verify that Argo CD adopted the G07 namespace, with
`kubectl get namespace server-management -o yaml --show-managed-fields`: the labels are still exactly the
`managedNamespaceMetadata` labels (plus `kubernetes.io/metadata.name`), the `managedFields` name an Argo CD
manager next to the G07 one, and `creationTimestamp` is the G07 one (adopted, not recreated). Labels missing or
changed -> stop and fix `application.yaml` / the namespace before G09.

### G09 - Smoke from Hermes

`/livez`, `/health`, `/docs`, `inventory list hosts` (ro token); NetworkPolicy deny test from a throwaway pod;
the Prometheus target is up.

### G10 - Backup and restore drill

Manual run of the backup job -> dump + sha256 + `backup_run` row. Restore drill into `msm_restore_test`, compare
counts, drop it ([backup and restore](backup-restore.md#restore)).
Needs chart >= 0.1.3 synced (check the ConfigMap `mr-server-management-scripts` carries `pg_isready`): up to 0.1.2
`backup.sh` / `restore.sh` connected once at start, before the NetworkPolicy admitted the new pod (~0.5 s), and
failed with `Connection refused`. Now the log may show a short wait; `PostgreSQL not reachable after 60 s` means
the database or the NetworkPolicy really blocks the pod.

### G11 - Relock node-a

`server-lock relock node-a` ALONE, then `server-lock check node-a` = 3. No leftovers (test namespaces, port-forwards).
End of the node-a window.

### G12 - Initial import

From the LIVE files (Hermes-local) and the API under D4: `inventory import --initial --dry-run --out snap.json`
-> **OWNER reviews the conflicts** -> `inventory import --initial` -> `inventory diff --from-files ...` exit 0 ->
`inventory generate all --out-dir <tmp>` -> `cmp` registry, SSH config, ssh-sudo, servers.yaml; the
Server-Groups per-group conversion diff is shown to the owner. Freeze notice to the owner: no edits to the 5
source files until G14. The initial import sets `entity_type = server` for every host (population sets the
real types) and `entity_types` stay the migration seed.

### G13 - Standing exception

Register `server-inventory-api` with the owner's D4 text verbatim (`POST /v1/exceptions`, authorization
required).

### G14 - Switch (A1, D3, c2-e4, c3-a1)

**OWNER go.** `migration.switched` stays false until step 8. Any failure in steps 3-8 -> [Unswitch](#unswitch) ->
report -> the owner decides on the G12/G13/G14 retry.

1. Freeze check: under the lock flock, `inventory diff --from-files <the live 5>` -> exit 0 with ZERO drift lines
   (the G13 exception is already in both); any drift -> STOP (owner: re-run G12 with `--replace` + G13, or abort).
   A database imported before P2-D5 lacks the vault IP/User notes and shows drift on those `vault_row` cells:
   re-run G12 with `--replace` + G13 using a CLI that has P2-D5, then repeat this check.
2. Config C (`/opt/data/server-management/config.json`): `allow_live_write: false`, the 5 paths, `state_dir`,
   `token_helper`, `pre_switch_dir`.
3. `hermes/install.py --pre-switch-copy /opt/data/server-management/pre-switch/<UTC> --config C --server-lock
   /opt/data/bin/server-lock --server-registry <the skill's scripts/server-registry.py>`: 5 artifacts + both
   original tools + `manifest.json`, re-hashed; refused while any host is UNLOCKED.
4. `hermes/install.py --prefix <P> --config C --lib <L> --pre-switch <DIR>`: run it with the BASE interpreter
   (B17:n2) and install `requirements/cli-yaml.lock` into the install root's venv as the installer prints; core
   copy before the atomic wrapper replace; `check` codes compared.
5. Before the live write: `inventory generate server-groups --out-dir <0700 tmp>` with a copy of the live
   Server-Groups.md as the template must be byte-identical to `convert_legacy(<live file>)`, i.e. its diff to the
   live file is exactly the 8 marker lines (one begin/end pair per group) and the 4 separator rows normalized to
   `|---|`, no other line (a legacy table that differs from the database is refused, B12-F4 - never pass
   `--overwrite-hand-edits` here). Then `allow_live_write: true`; `inventory generate all --live --adopt`:
   registry diff = only the new exception, the other files identical, Server-Groups = that checked output.
6. The no-agent cron job `msm-lock-sync` (`inventory lock sync`, every 15 min); its id -> `DIR/cron-id`. Until
   step 9 its runs exit 1 with `no audit cursor (migration not switched)`; the other sync steps still run.
7. Verify: `server-lock check` exit codes per host unchanged; `ssh -G <alias>` shows `proxycommand /bin/false`
   for LOCKED hosts; `server-registry.py list` via the API.
8. ONLY if step 7 passed: `inventory migration switch` -> `switched: true`.
9. Audit cursor: `inventory lock audit-reconcile` (report only) -> `missing: 0` expected (the G12 import holds
   every audit.log line); then `inventory lock sync` sets the cursor to EOF itself (stderr `audit cursor set to
   the end of audit.log`, `pushed: 0`, exit 0). `missing` > 0 -> the report to the owner, then
   `inventory lock audit-reconcile --apply` (until then the sync refuses with `no audit cursor and <n>
   audit.log line(s) the database lacks`). `stat -c %a <state_dir>/backups` -> `700` (a CLI before this fix
   created it 0755: `chmod 0700` it; the next backup tightens it as well).

From here on unlock texts are one line (B17:j1) and the database is the master of every field.

### G15 - Population 1 (notes)

`inventory extract-notes` + agent proposals per [population](population.md) -> **OWNER** sees the summary ->
`inventory ingest` with sources (dry-run first).

### G16 - Population 2 (probes)

Per host, one at a time, node-a included: **OWNER unlock** (verbatim, task `server-inventory-survey-<host>`) ->
survey (`survey/host-survey.sh` over ssh; `survey/adb-survey.sh` for ADB; container host: `podman ps`
read-only) -> `inventory survey-ingest` -> relock ALONE -> `check` = 3 -> next host. First live proof of the API
unlock path.

### G17 - Gap report

`inventory gaps` -> gap report to the **OWNER**; answers via `inventory set ... --source owner:<date>`.

### G18 - Grafana PR

Merge the mr-do-observer PR (D10) after G08-G10. Verifying datasource health/panels with cluster access needs a
separate unlock (task `server-inventory-grafana-verify`), relock alone after.

### G19 - Skills, vault, memory

homelab-host-lifecycle (DB = source of truth, generated artifacts, onboarding/rename/decommission through
`inventory`, owner-lock section incl. no break-glass and the never-export rule, pre-switch copy + unswitch),
server-godfather (server-registry wrapper, generated servers.yaml), k8s-deployment-operations (cluster facts),
vault note on top of `Projects/Server-Groups.md` (generated per-group blocks), memory Hosts line.

### G20 - Final check

`server-lock status` -> every host LOCKED; a local and a database relock line for every unlock of this run;
queue empty; audit cursor at EOF; no leftovers; the pre-switch copy path reported (kept until the owner declares
the switch final -> [decommission](decommission.md#pre-switch-copy)).

## Upgrade a released version

Every release after G02 that changes the API image, and above all one that carries a migration (examples: v0.1.1
with `0005`, v0.2.0 with `0006`), goes in this order. Run by the orchestrator and the OWNER, never by the swarm.

1. **Merge** the feature PR (merge commit, head sha pinned in the merge call). Argo syncs the chart; the API image
   stays the pinned old one, so no migration runs and the schema is unchanged. Do NOT upgrade the Hermes lib yet:
   the old API refuses fields the new lib sends (0.1.0 answers 422 to `cpu_threads`).
2. **Tag** `vX.Y.Z` on that merge commit and push the tag; `image.yml` publishes the image. Read the index digest
   and cross-check it anonymously (G02). A failed release never reuses a tag.
3. **Pin PR**: `api.image.tag` + `api.image.digest`, Chart `appVersion`, and the chart `version` bumped ONCE here
   (the feature PR leaves it alone when it changes no template or default: a label change alone recreates the
   API pod). CI green, leak scan.
4. **Backup first, then merge the pin PR inside the owner's unlock window**: the OWNER unlocks the cluster host for
   the release task with the verbatim text; confirm a fresh successful backup ([backup and
   restore](backup-restore.md)) - a migration has NO down migration. Argo recreates the API pod (strategy
   Recreate: a short outage, `server-lock unlock` answers offline / exit 4 meanwhile) and the `migrate`
   initContainer applies the pending files, each in one transaction, checksum-verified, under an advisory lock.
   Never apply a migration file by hand (psql).
5. **Failure / rollback**: a failing migration is rolled back completely and the API stays down; revert the pin PR
   and the old image runs again on the unchanged schema. Once a migration is applied, NEVER pin back to an older
   image (its `migrate` refuses `applied migration NNNN is missing on disk`): roll forward with a fixed release,
   or restore the backup taken in step 4.
6. **Verify in the same window, then relock** (`server-lock check` = 3): `/health` reports the new migration; for
   0005: a surveyed host has `cpu_threads` set, `cpu_cores` null and `sources.cpu_threads.kind = survey`; a
   notes/owner-sourced `cpu_cores` is unchanged.
7. **Hermes lib** (only after step 6), from a checkout at the tag: `hermes/install.py --upgrade-lib --prefix P
   --config C --lib L --server-lock T --server-registry R --dry-run`, then the same without `--dry-run`. P, C and L
   are the INSTALLED values: `msm_config` and `lib_dir` of the sibling `server-lock.msm.json` /
   `server-registry.msm.json`, and the prefix their `python` lies under - the installer refuses anything else
   (exit 3, nothing changed). Avoid the minute of the `msm-lock-sync` cron run. The installer rewrites venv,
   launcher and sibling configs, backs the old lib up to `L-backup-<UTC>/`, swaps the new one in atomically under
   the lock flock, runs the installed `inventory --help` and compares `server-lock check` for every host; any
   failure puts the old lib back (exit 3). Afterwards `server-lock check` = 3 for every host. Lib backups are
   never pruned: remove old `L-backup-*` directories by hand once the new lib is verified.
8. **Stale pre-switch value**: when the config still names a pre-switch copy that no longer exists,
   `hermes/install.py --drop-pre-switch <that dir> --config C` clears `pre_switch_dir` (nothing else changes).
9. **Survey** (0.1.1): run no `survey-ingest` between step 4 and step 7 (the old lib would write logical CPUs
   into `cpu_cores` again). Afterwards ingest only files of the current scripts (`msm-survey/2`); a
   `msm-survey/1` file is refused - survey the host again.

### Release notes 0.2.0 (`0006`, P2-D8: RAM and disk sizes)

Same steps 1-9; what is specific to this release:

- Step 1: the 0.1.1 API answers 422 to `disks` and to the new required-fact entries - neither the new lib nor
  the notes fill runs before step 6.
- Step 4: `0006_disks_sizes.sql` creates the table `disk` (with its touch, provenance and secret-guard
  triggers), widens the required-facts grammar (`disk>=N`, `storage.<k>`), appends `disk>=1` and
  `storage.size_bytes` to the `server` and `nas` profiles (owner edits stay), replaces `reporting.gaps` and adds
  `reporting.hardware`, `reporting.disks`, `reporting.storage` (SELECT for `msm_grafana`). It adds no constraint
  that existing rows violate. No down migration: once applied, never pin back to 0.1.1.
- Step 6: `/health` reports `0006`; `GET /v1/export` lists `disks: []` on every host; `inventory gaps` lists
  `disk>=1` for every `server` / `nas` host until the notes fill and the re-surveys (expected - the Grafana
  gap panels rise too); a read of `reporting.hardware` as `msm_grafana` returns one row per host.
- Step 7: right after the lib upgrade `inventory generate all --out-dir DIR` + `cmp` against the live files
  must still be EQUAL - RAM/Disk columns appear only where a group's vault columns name them.
- After step 7, one group at a time: `PUT /v1/groups/<g>` with `vault.columns` = the current columns with
  `RAM`, `Disk` inserted after `User`; the next generation rewrites that group's block only (prose outside the
  blocks is byte-identical); RAM/Disk values are derived, never read from `vault_row.cells`.
- Notes fill (hosts the survey cannot reach): `hardware.memory_mb` through `msm-proposals/1`; `disks` and
  `storage` through reviewed `PUT /v1/hosts/<h>/facts` bodies with a `notes` source per value citing the vault
  line ([population](population.md)). A re-survey later replaces a notes-only disk list by the measured disks when each notes disk gets a measured
  size (else one `disks` conflict; read it before `--prefer survey`).
- Step 9: ingest only `msm-survey/3` files (scripts of 0.2.0); `msm-survey/2` and `/1` files are refused -
  survey the host again under its own owner unlock.
- The Grafana Hardware panel (separate dashboard repository) reads `reporting.hardware`: merge it only after
  `0006` is live, or the panel errors (missing relation).

### Release notes 0.2.1 (`0007`, P2-D9: OS view for the Grafana page)

Same steps 1-9; what is specific to this release:

- Step 4: `0007_reporting_os.sql` adds the view `reporting.os` (one row per host: `host`, `group_name`,
  `os_name`, `os_version`, `kernel`, `arch`; NULLs for a host without OS facts) and grants SELECT to
  `msm_grafana`. No table, constraint or existing view changes. No down migration: once applied, never pin back
  to 0.2.0.
- Step 6: `/health` reports `0007`; a read of `reporting.os` as `msm_grafana` returns one row per host.
- Step 7: the lib has no change that needs this migration; `inventory generate all` + `cmp` stays EQUAL.
- The reworked Grafana page (separate dashboard repository; its OS column reads `reporting.os`): merge it only
  after `0007` is live, or the panel errors (missing relation).

### Release notes 0.2.2 (unreleased draft, no migration; issue #14: generated-file text through the API)

Unreleased: `pyproject.toml` and `docs/openapi.json` stay at 0.2.1 until the release bump, which lands with the
release (the version mentions "0.2.2" in these docs name that coming release).

Same steps 1-9 (no migration: step 4 recreates the API pod only); what is specific to this release:

- New routes `PATCH /v1/hosts/{name}/vault-row` and `PUT /v1/hosts/{name}/artifacts/{artifact}` (rules:
  [API](api.md#generated-file-text-of-a-host-issue-14)): a host's `Server-Groups.md` cells and its comment lines
  in the SSH config / ssh-sudo change with a required source and a `host:text` event per changed path (the
  newest 20 per host and path are kept; the API prunes older ones). Before 0.2.2 only an import could change
  them, so they went stale when a host's role changed.
- `host:text` joins the reserved event kinds (`POST /v1/events` 422, `DELETE` 409). `POST /v1/events` now takes
  only kinds of `a-z`, `0-9`, `-`, `_` (first a letter or digit, at most 64); any other kind is 422
  `invalid-kind` (a client posting `Wartung` or `Änderung` must switch to `wartung` / `aenderung`). Stored
  kinds stay readable. Tools that read events compare the kind exactly (`host-text` or `llm_history` posted
  by a client is not the reserved `host:text` / `llm-history`).
- Shared rules in `validate`: `is_ssh_host_comment_start` / `rename_ssh_host_comment` (the SSH config comment
  split rule: `# <name>` followed by the end or a non-word character - for names ending in a letter or digit
  the same as before; the rename rewrites a line's leading pattern when that pattern - matched over the entry's
  old Host patterns only, longest first, the parser's own set - is itself renamed, e.g. `# host.lan ...` for a
  rename of the pattern `host`, but not `# host.lan ...` while `host.lan` is a kept pattern, and never because
  of a host name or alias that is no Host pattern of an imported entry)
  and `check_ssh_sudo_comment` (`#` or `# text` without trailing whitespace - what the ssh-sudo parser
  stores; the generator and `snapshot.validate` apply it too, so an import with another ssh_sudo comment line
  is refused instead of breaking `inventory generate`).
- The `lock-fields` 422 of the host routes never echoes a secret-shaped key (the body is secret-scanned
  first); `PUT /v1/hosts/{name}/facts` answers 404 (not 500) for a host deleted while the request runs. The host
  and host-text routes refuse a body beyond cheap shape limits (depth, items, string length) first, with a
  fixed 422 reason ([API](api.md#generated-file-text-of-a-host-issue-14)); `PUT .../facts` checks them on its
  whole body (a `storage` list of more than 10000 volumes was written before), 422 `invalid-facts`.
- A vault cell written through the API, and a group's vault heading, intro lines and columns written through
  `POST /v1/groups` / `PUT /v1/groups/{name}`, are plain text plus links written exactly as
  `[text](https://...)`, `[text](http://...)` or `[text](mailto:...)` (an allow-list, owner decision in the
  last review round; [API](api.md#generated-file-text-of-a-host-issue-14) has the exact grammar). Anything
  else holding `[`, `]`, `` ` ``, `<`, `{`, a character reference (`&name;` / `&#n;` / `&#xh;`, a numeric
  one also without `;`), a control or a format character is 422 (`invalid-vault-row` / `invalid-group`) with a
  fixed reason that explains the allowed form; `RAM > 16 GB`, `R&D`, `A & B` and `HTTPS://` in a link stay.
  Relative links, link titles, reference links and code spans that were accepted by the earlier drafts of this
  rule are refused now. Imports keep their rule, so live text may lie outside the allow-list: a cell sent with
  its stored value is not judged, and `PUT /v1/groups/{name}` takes a heading, intro line or column equal to the
  stored one at the same position unchanged (sending a live group back never fails); a changed intro must have
  every line in the allowed form (the lines render as one paragraph). To change such a cell or intro through the
  API, rewrite it in the allowed form (a code span becomes plain text). A request of `null`s alone removes stale
  cells of a host without a `server_groups` entry.
- Tests: `requirements/dev.txt` adds `markdown` and `markdown-it-py` (test-only, hashed in `dev.lock`; the API
  image is unchanged) for `tests/test_markdown_render_fuzz.py`, a seeded differential render check of the
  allow-list.
- `GET /v1/hosts/{name}` and every host write (`POST/PUT/PATCH /v1/hosts...`, `PATCH .../vault-row`,
  `PUT .../artifacts/{a}`, `PUT .../facts`) answer from the host's own rows (`snapshot_io.export_host`, the same
  JSON as the host in `GET /v1/export`) instead of exporting the whole database inside the write transaction.
- Step 7: the new lib adds `inventory set HOST vault_row.cells.<Column>=... / artifacts.<a>.comment_before=...`
  (an empty comment value and a key given twice - also a pair plus the same key in `--file`, and for `inventory
  service` - are exit 2 naming the key; `[]` clears); the old lib keeps working against the
  new API (it never sends these keys). Before the lib upgrade, write the
  values with the API directly.
- Step 6 check: set a stale cell / comment of one host with `--source owner:<date>`, then `inventory generate all
  --out-dir DIR` shows the new text in that host's row / Host entry only, `GET /v1/events?host=<h>&kind=host:text`
  lists the change, and after the next `inventory lock sync` generate + `cmp` against the live files is EQUAL.

## Unswitch

On a G14 failure, or later on an owner go: `hermes/install.py --rollback --pre-switch DIR --config C --prefix P
--hermes-bin /opt/hermes/.venv/bin/hermes --authorization "<owner verbatim>"`, in this order:

1. verify DIR against `manifest.json` (ignoring `DIR/cron-id` and earlier `DIR/unswitch-*` archives) -
   mismatch, missing file, an UNLOCKED host in the copy or a config whose paths differ -> exit 3, nothing changed;
2. config `allow_live_write: false` (atomic) - from here no regeneration or sync writes any artifact;
3. `hermes cron remove <DIR/cron-id>` (if recorded), then `hermes cron list` must show neither that id nor any job
   running `inventory lock sync` (an orphan job is found by its command, c4-e5);
4. restore `server-lock` and `server-registry.py` from DIR (tmp in the same directory + `os.replace`, an
   executable `server-lock` at every instant), then remove the `*-core` files and the sibling `*.msm.json`;
5. under the lock flock: every artifact that differs from the copy is first saved to `DIR/unswitch-<UTC>/<role>`
   with its line-diff count reported (owner prose written after the switch, c4-e1); the state_dir runtime files
   (`queue/`, `pending-purge.json`, `audit-cursor.json`, `generated.json`) move to `DIR/unswitch-<UTC>/state/`
   (c4-e2); then the 5 artifacts are restored byte-identically (the copy is all-LOCKED: this can only lock;
   unlocks made after the switch are revoked);
6. `inventory migration unswitch --authorization ...` -> `migration.switched` = false (API offline: steps 1-5 are
   done, exit 4 `switched not reset`; rerun when online);
7. verify: tools + artifacts sha256 == manifest, `server-lock check` = 3 per host, cron absent, switched=false.

Idempotent: a second `--rollback` changes nothing. The local registry no longer shows the D4 exception
`server-inventory-api` until G13 is repeated (c4-a1). `audit.log` is append-only and stays.

Retry path: `inventory export --out <file>` FIRST (keeps a copy of everything the database learned after the
switch), then G12 with `inventory import --initial --replace` + G13 + G14. `--replace` drops every DB-only fact
(hardware, OS, services, provenance, events, group doc links - B7-N5, c4-e3); no command re-imports an export
snapshot (A1 forbids merge import), so after a late unswitch (after G15-G17) the owner must re-run population or
re-enter the facts from the export by hand. Tell the owner before a late unswitch.
