# Data model (plan 1.2-1.5; D6, D7, A1, A2, s5)

PostgreSQL 18, database `msm`. Tables live in `public`, the read-only Grafana views in `reporting`. Versioned
SQL migrations `migrations/0001_core.sql` ... `0007_reporting_os.sql` (applied by `python -m msm_api.migrate`,
advisory lock, one transaction per file, checksum per file in `schema_migrations`). Migrations are frozen from
the first deployment on: every later change is a new numbered file ([decisions](decisions.md#b17-follow-ups-t52-carries-these-into-the-runbook)).

Related: [API](api.md) · [lock model](lock-model.md) · [population and provenance](population.md).

## Common columns

`id bigint identity`, `created_at` / `updated_at` (trigger), `attributes jsonb` (an object; keys
`^[a-z][a-z0-9_]{0,63}$`, `$yaml` reserved) for future fields (D7). Timestamps that must round-trip byte for byte
are stored as `*_text` next to the parsed value.

## Tables

| Table | Key columns (host FKs `ON DELETE CASCADE` unless noted) |
|---|---|
| `schema_migrations` | version PK, checksum, applied_at |
| `entity_type` | name PK, applies_to (`host` / `service`), description, `required_facts text[]` (gap profile) |
| `setting` | key PK, value jsonb: `lock.version`, `lock.default_state` (= `"LOCKED"`, migrations only), `migration.switched` |
| `host_group` | name UQ, description, usage_rule, hard_restriction, sort_order, ssh_comment[], vault_heading, vault_intro[], vault_columns[] |
| `host` | name UQ (`^[a-z0-9][a-z0-9._-]{0,62}$`), entity_type FK, group_id FK RESTRICT, device_hostname, role, purpose_restriction, status, is_container_host, notes_link, sources |
| `host_alias` | host_id, alias UQ (same rule), ord; an alias never equals a host name and vice versa |
| `network_interface` | host_id, ifname, ip inet, mac macaddr, kind, dhcp, reservation, is_primary (one per host), ord, sources |
| `access_method` | host_id, protocol (ssh / adb / http), port, credential_ref, sudo_secret_ref (`^[A-Z][A-Z0-9_]{2,63}$`), password_login |
| `ssh_host_option` | host_id, ord, keyword (allow-list; never ProxyCommand, LocalCommand, Match, Include, RemoteCommand, PermitLocalCommand), value (checked per keyword) |
| `artifact_entry` | PK(artifact in ssh_config / ssh_sudo / lock_registry / server_groups, host_id), sort_order, names[] (SSH Host patterns, ssh-sudo tuple), comment_before[] |
| `artifact_text` | PK(artifact, slot): `ssh_config.header`, `ssh_config.defaults`, `lock_registry.header`, `lock_registry.exceptions_comment`, `ssh_sudo.password_login_comment`, `llm_registry.header`; the SSH guard is a constant of the generator, never a slot |
| `vault_row` | host_id PK, cells jsonb (non-derivable cells: Access, Role/Status; `IP` / `User` = only the verbatim note after the derived value, P2-D5), sort_order |
| `doc_link` | host_id or group_id, kind, target, title |
| `hardware` | host_id PK, vendor, model, cpu, cpu_cores (PHYSICAL cores), cpu_threads (LOGICAL CPUs, 0005), memory_mb, gpu, arch, attributes, sources |
| `os_info` | host_id PK, os_name (the distro NAME only, e.g. `Ubuntu`), os_version (e.g. `24.04`), kernel, arch, attributes, sources |
| `storage_volume` | host_id, mount, fs, size_bytes, export_rule, purpose, sources - a MOUNTED filesystem (df size) |
| `disk` | host_id, ord, name (kernel device name, null for a notes value), model, size_bytes (> 0 or null), kind (`ssd`, `hdd`, `nvme`, `sd`, `emmc`, `usb`, `unknown`), transport, rotational, attributes, sources - a PHYSICAL disk (0006, P2-D8) |
| `service` | name UQ, kind FK entity_type, host_id NULL, namespace, argo_app, endpoint_url, lb_ip, port, protocol, repo_url, status, sources |
| `event` | host_id NULL, at_text, at, kind, action, detail, task, source, ord (unreleased 0.2.2: kind `host:text` = the journal of the vault_row / comment_before writes, the newest 20 per host and `detail.path` - the API prunes older ones when it writes a newer one, [API](api.md#generated-file-text-of-a-host-issue-14)) |
| `llm_server` | host_id PK, record_name UQ (the servers.yaml key), typed fields (model, quantization, backend, context, endpoint, objective, state, llm_active, workload_lock, authorized_workload, lock_owner, lock_reason, ...), checklist jsonb, layout jsonb, revision, sort_order |
| `backup_run` | started_at, finished_at, file_name, size_bytes, sha256, status (ok / failed), message |

### Lock tables

| Table | Columns |
|---|---|
| `host_lock` | host_id PK, state, unlocked_for, unlocked_by_text, unlocked_at_text, extra jsonb, extra_order[], lock_seq; LOCKED <=> unlocked_* null; changed only through `msm_lock_change` with a new audit row |
| `lock_exception` | id PK (id rule), fields jsonb, field_order[], sort_order |
| `lock_exception_lane` | PK(exception_id, lane, host_id), keys[] - which keys of an exception name which host |
| `lock_audit` | seq bigserial UQ, ts_text, action, host_id NULL (`ON DELETE SET NULL`), host_text, by_user, task, authorization_text, previous_state, previous_task, exception_id, details jsonb, key_order[], source (local / api / import / lock-sync), natural_key UQ |

Lane rule: key K of an exception links host H when K's value equals H's name, an alias or an IP, or is a URL
whose host part is one of them. `lane(K)` = K's prefix before the first `_` when that prefix starts at least two
keys of the exception and one of them ends in `_for_review`, `_url` or `_model`; otherwise `main` (the whole
exception belongs to H). `msm_inventory/lanes.py` is the single implementation.

## Entity types (extensibility)

Seeded by 0001: hosts `server`, `nas`, `device`, `adb-device`; services `k8s-app`, `http-endpoint`,
`llm-endpoint`. `required_facts` drives the gap report (`hardware.cpu`, `hardware.memory_mb`, `os.os_name`,
`os.kernel`, `os.os_version`, `interface.mac`, `storage>=1`; since 0006 also `disk>=1` and `storage.size_bytes`
for `server` and `nas`). Entries: `hardware.<k>` / `os.<k>` (the column or attribute k is set), `interface.<k>`
(ANY interface has k), `storage.<k>` (EVERY volume has k; a host without volumes is reported by `storage>=N`;
name a fact column or attribute - for a row key like `id` / `host_id` the SQL side always finds it and the
export has none, so the two sides differ),
`storage>=N`, `disk>=N` (at least N rows), `service.<k>` (never missing). SQL `reporting.gaps` and Python
`msm_inventory/gaps.py` implement the same rules (parity test). The initial import sets `entity_type = server` for
every host because no source format carries a type (T23-FFIX-1); population sets the real type and `inventory
gaps` lists the missing facts until then. An import snapshot carries `entity_types: []`: the catalogue is the
migration seed, maintained by the owner, and `--replace` never deletes seeded types (T24B-FFIX-1).

Recipe for a new kind of record or field:

1. A new fact of an existing table: put it under `attributes.<key>` (with a source) - no migration needed.
2. A new entity kind: `POST /v1/entity-types {name, applies_to, description, required_facts}`.
3. A new typed column or table: a NEW numbered migration (`0008_<name>.sql`; the last one is 0007) that creates the column/table with
   its constraints in the same file, adds it to the `msm_reject_secrets` trigger list and the provenance trigger
   when it holds facts, extends `reporting.*` when Grafana should see it; then `snapshot.py`, the API models and
   `docs/data-model.md`. Existing tests must stay green (migration rule c2-a5).

## Field ownership (s5)

After the initial import the database owns every field (A1). Import precedence is for the one-time migration
only (a conflict is reported, the first source wins, the owner reviews the report before importing).

| DB field | Import source (precedence ->) | Rendered into |
|---|---|---|
| host.name | registry `name` -> SSH Host pattern -> vault Host cell -> servers.yaml key / `server.host` | all 5 artifacts |
| host_alias | registry `aliases` (order); SSH / ssh-sudo pattern lists in `artifact_entry.names` | registry, SSH config, ssh-sudo |
| primary interface ip | registry `ip` -> SSH `HostName` (an IP) -> vault IP cell (its value, also when a note follows) -> servers.yaml `server.host` | registry, SSH config, ssh-sudo tuple, vault block |
| host group | registry `group` -> SSH group block -> vault section | registry, SSH config, vault block |
| ssh_host_option | SSH config only | SSH config; vault User cell |
| access sudo_secret_ref, password_login | ssh-sudo only (dict key, `PASSWORD_LOGIN`) | ssh-sudo |
| access credential_ref (LLM) | servers.yaml `access.credential_ref` | servers.yaml |
| host_lock | registry, initial import only (audited `import` rows) | registry |
| lock_exception + lanes | registry only | registry |
| lock_audit | audit.log (initial import, then cursor pushes) | not generated (local journal) |
| llm_server, hardware/os of LLM hosts, LLM history events | servers.yaml (layout `$ref` leaves) | servers.yaml |
| hardware / os / storage / interfaces of other hosts | notes proposals, survey ingest (A2), each with sources | reports, Grafana, gaps |
| host_group texts | SSH group comments; vault heading / intro | SSH config; vault (new sections only) |
| vault_row cells | vault table (IP / User: the note after the value) | the group's vault block |
| service | servers.yaml endpoints (`<record_name>-llm-endpoint`, kind `llm-endpoint`, status null - T24B-FFIX-3), exception URLs, notes proposals, survey | reports, Grafana |

Import rules decided from the real file structure (T23-FFIX-2): role = the vault `Role/Status` or `Role` cell (a
table with only `Status`, or without such a column, gives null); every `### <host>` heading (first token = a host
of the group, full heading text as title) is a vault doc link; the group usage rule = the first SSH group comment
line after the description that does not start with `HARD: `, taken as written (a placeholder such as "no hosts
yet" becomes the rule; the owner edits it after import).

Vault cell notes (P2-D5, real data is the contract): a vault IP or User cell is `<value>` or `<value> <note>`
(`-` = no value), e.g. `<ip> (<ifname>)`, `<ip> (DHCP, hostname `x`)`, `<ip> (...) = <text>`, `<user> (<note>)`,
`- (<note>)`. The value is the derived fact (the IP takes part in the IP precedence and the cross-check like a
plain IP cell; an IP value that is neither `-` nor an IPv4 address refuses the import); the note - everything
after the first space, byte for byte - is stored as `vault_row.cells['IP' / 'User']`. The generator renders
`<db value> <note>` (`- <note>` when the database has no value), so import -> render gives the legacy cells
back for every row, and the note follows a later change of the value. An Access cell whose first word is `adb`
(any case; the real form is `ADB key ...`) gives the adb access row (port 5555). Before the switch the vault file
still holds legacy tables: rendering replaces a legacy table of a known group only when its columns and rows
equal the database rows, otherwise it is refused (B12-F4; the refusal names the re-import first and
`--overwrite-hand-edits` last, as lossy) - a lossy database can never drop vault text silently. A note that is
blank or ends in whitespace (reachable only through an API import body) refuses the render with its own reason.

## Provenance (A2)

Fact tables (`hardware`, `os_info`, `network_interface`, `storage_volume`, `disk`, `service`) carry
`sources jsonb` = `{<column or attribute key>: {kind, ref, at}}`, kind in `import`, `notes`, `survey`, `owner`,
`api`, `derived`. Trigger `msm_require_sources` (0001): on INSERT every non-null fact and every attribute key
needs a source; on UPDATE every changed value needs a source entry distinct from the old one (a re-stamped `at`
counts), else SQLSTATE 23514 `stale source for <k>`; removing a value removes its source. The API stamps
`{kind: api, ref: "api:<route>:<request-id>", at: now}` for a changed value without a client source; a client may
send its own entry of any kind for a new or changed value (c2-e5, B7-N4). Refs: [population](population.md).

## CPU cores and threads (0005, P2-D7)

`hardware.cpu_cores` counts physical cores (sockets x cores per socket), `hardware.cpu_threads` logical CPUs
(what the kernel schedules on; SMT doubles it). Until P2-D7 the survey wrote the logical count into
`cpu_cores`; migration 0005 adds `cpu_threads` (integer > 0) and moves every `cpu_cores` value whose source kind
is `survey` to `cpu_threads` with its source entry unchanged (`cpu_cores` becomes null for those rows). Values
from notes, owner, import, api or derived sources were written as physical cores and stay (a row whose
`cpu_threads` is already set is never moved: a second run by hand changes nothing). The survey now reports both,
(`msm-survey/2` in 0.1.1, `msm-survey/3` since 0.2.0); `survey-ingest` refuses `msm-survey/1` files, whose
`cpu_cores` were logical CPUs and would undo the move. Apply 0005 only through the `migrate` initContainer, after a fresh backup; there is no
down migration ([deploy runbook](deploy-runbook.md#upgrade-a-released-version)). `hardware.model` on Lenovo machines is `<product_version> (<product_name>)` (owner form).

## RAM and disks (0006, P2-D8)

`hardware.memory_mb` is the measured usable RAM (MemTotal), not the nominal size: a 2 GB board reports about
1.8 GiB. `storage_volume` stays the mounted-filesystem record (df sizes; a notes value like `/data 8.1 G` is a
filesystem size). The new table `disk` holds PHYSICAL disks: from the survey (`lsblk -J -b -d`, else
`/sys/block`; the adb survey reads the eMMC) or from notes/owner values (nominal size, no device name). Not a
disk: loop, ram, zram, dm-, md (RAID), sr, nbd, mtdblock, ZFS volumes (zd), Ceph RBD, DRBD, pmem, null_blk,
iSCSI LUNs (transport iscsi), the eMMC boot/RPMB areas, the Synology `synoboot` flash and removable devices
without a size. No serial numbers are stored. Triggers: `msm_touch`,
`msm_require_sources('id', 'host_id', 'ord')`, `msm_reject_secrets` (0006 creates them; 0003's loop covered only
the tables that existed then). A device name is unique per host. The snapshot stays `msm-snapshot/2` with the
additive host list `disks` (an older lib never validates an export). Survey re-runs: a disk list whose sources
are all `notes` is replaced by the measured disks (A9) only when every notes disk gets a measured disk WITH a
size - fewer measured disks or one without a size is one `disks` conflict and the notes stay unless
`--prefer survey` (R2: a weaker measurement never replaces notes); a measured kind that differs from the notes kind of the
paired disk is a conflict and the notes kind stays unless `--prefer survey` (USB bridges report SSDs as
rotational).

Cell text (`msm_inventory/sizes.py`, shared by `Server-Groups.md`, `inventory list hosts` and - as a
parity-tested SQL copy - `reporting.hardware`): RAM below 1024 MiB as `457 MiB`, else GiB with one decimal
(`14.4 GiB`); Disk = the disks grouped by their size text, largest first, decimal units (`2x 4 TB + 500 GB`):
whole GB below 1000 GB, TB with at most one decimal above, whole MB below 1 GB; a disk without a size is `?`;
`-` (null) without a value. Rounding is half up on the exact integer.

`Server-Groups.md`: `RAM` and `Disk` are reserved DERIVED vault columns (like Host / IP / User): never read
from `vault_row.cells` (the builder drops them; the unreleased 0.2.2 cell route refuses them; a cell of that name from an
import is stored but never rendered - the generator overwrites it), formatted and rendered only for a group whose vault columns name them - the owner
adds them after `User` with `PUT /v1/groups/<g>` once the 0.2.0 lib is installed, so the lib upgrade itself
renders byte-identical files.

## Secret guard (0003, D7)

`msm_reject_secrets()` on every table except `backup_run` and `schema_migrations` walks the row (columns and
nested JSON) and refuses secret-shaped values with SQLSTATE 23514 `secret-shaped value refused at <path>` (the
value is never echoed). Keys are normalised and refused when they name a secret (`password`, `secret`,
`apikey`, `token`, `auth`, ...) unless the last word names a reference (`ref`, `name`, `env`, `path`, `file`,
`login`, `method`, `type`, `count`, ...: `sudo_secret_ref`, `password_login` are fine). Values are refused for a
PEM private-key header, vendor token shapes (`ghp_`, `github_pat_`, `glpat-`, `xox?-`, `sk-`, `AKIA`), a JWT, or a
run of >= 40 token characters (lowercase hex of 40/64 and separated identifiers/paths excepted). Since 0005
(P2-D7 B3) a path segment word may also be CamelCase - two or more humps `[A-Z][a-z]{2,}[0-9]{0,4}` (at most 4
trailing digits per hump) and nothing else (a NAS share path such as `/volume1/@appdata/ContainerManager/...`);
identifiers keep the plain word rule. Also since 0005, a word of 24 or more characters that contains a digit
(hex, base36, a long number) is a token, never a word - in paths and identifiers alike, so
`/api/keys/<32 hex>/item` is refused (it passed under 0003). The guard runs on writes: a stored row is checked
again when it is next written.
`msm_inventory/secret_guard.py` implements the same rules; one corpus (`tests/data/secret_corpus.json`) is tested
against Python, API and database.

## Validation (e2)

`msm_inventory/validate.py` (mirrored by database CHECKs): host/alias/group/exception id/record_name
`^[a-z0-9][a-z0-9._-]{0,62}$` (rejects the placeholder `[former-server]`); SSH options from an allow-list with a
value rule each; secret names `^[A-Z][A-Z0-9_]{2,63}$`; single-line texts without control characters, <= 2000
characters (free-text note fields <= 16384, B11-D1; journal texts <= 2000 including line feeds, B17:j2); markdown
cells without `<!--`/`-->`; registry values without ` #`. Every generator re-parses its own output with the
consumer's parser before the atomic write.

## Roles (0004)

| Role | Rights |
|---|---|
| `msm_admin` | owner (superuser of the instance): migrations, restore |
| `msm_app` | DML on the public tables (API); lock state only via `msm_lock_change`; `lock_audit` append-only; `backup_run` read-only; EXECUTE `msm_find_mentions`; no DDL, no TEMP |
| `msm_backup` | `pg_read_all_data` + INSERT on `backup_run` |
| `msm_grafana` | USAGE on `reporting` + SELECT on its views only; `default_transaction_read_only=on`, `statement_timeout=5s`; cannot execute `msm_find_mentions` |

Views: `reporting.hosts`, `reporting.groups`, `reporting.lock_state`, `reporting.lock_audit_recent`,
`reporting.services`, `reporting.events_recent`, `reporting.llm_servers`, `reporting.exceptions`,
`reporting.backup_runs`, `reporting.gaps`, and since 0006 `reporting.hardware` (one row per host: cpu, memory_mb,
`ram` text, `ram_source`, `disk_count`, `disk_bytes`, `disks` text, `disk_source`, `storage_count`,
`storage_bytes`, `storage_source`; source columns = the source kinds, e.g. `notes, survey`), `reporting.disks`
(one row per disk, with its `size` text and `source`) and `reporting.storage` (one row per volume, `source` =
the kind of the size's source, else of the row's other values), and since 0007 `reporting.os` (one row per host:
`host`, `group_name`, `os_name`, `os_version`, `kernel`, `arch`; NULLs for a host without OS facts); SELECT for
`msm_grafana`. Passwords are set as SCRAM-SHA-256 verifiers computed by the migrate
runner (never sent in clear).
`msm_app` and `msm_grafana` log in with `jit=off`, and `msm_find_mentions` / `msm_force_delete_host` pin
`SET jit = off`: the per-column mention queries plan above `jit_above_cost` on these small tables, and the
image's LLVM JIT then spends seconds compiling (seen in CI: the CLI's 5 s request timeout fired).

## Snapshot `msm-snapshot/2`

The contract between import builder, API, export and generators (`GET /v1/export`): `{format, settings,
artifact_texts[], entity_types[], groups[], hosts[{..., aliases[], interfaces[], access[], ssh_options[],
artifacts{}, lock{}, hardware, os, storage[], disks[] (0.2.0), llm, vault_row, doc_links[], events[], sources{}}], services[],
lock_exceptions[{id, fields{}, field_order[], lanes[], sort_order}], lock_audit[]}`. LLM leaves that YAML would
load as non-JSON types are tagged (`{"$yaml": "date" | "timestamp" | "float", "v": ...}`).
