# CLI `inventory` (plan 1.8; D5, A1, A2, c2-p2, c3-a1, c3-e1)

The Hermes-side client of the [API](api.md). Stdlib only (the LLM registry parse/generate lazily imports PyYAML
from `requirements/cli-yaml.lock`, installed into the install root's venv). Installed by `hermes/install.py` as
`<prefix>/bin/inventory`, which sets `MSM_CONFIG`; in the repository: `cli/inventory`. Configuration and
environment: [README](../README.md#cli-inventory-and-wrappers-hermes-host).

## Never export the test-guard env (c3-e1)

Never `export` (nor put in a profile, `.env`, terminal setup or tool config) `MSM_FORBID_LIVE`,
`MSM_RUN_TOOL_CHILD`, `MSM_EXTRA_LIVE_PATHS`, a `PYTHONPATH` with `tests/guard_site`, `LD_LIBRARY_PATH`,
`PYTHONHOME` or `PYTHONSTARTUP`. Every later `ssh` runs `/opt/data/bin/server-lock` through the `Match exec` guard,
which fails OPEN on any exit other than 3. Only the test runner applies the guard, per child process. Scripts
pass per-command values as `env VAR=... cmd`. Check before and after any work:

```bash
env | grep -cE '^(MSM_FORBID_LIVE|MSM_RUN_TOOL_CHILD|MSM_EXTRA_LIVE_PATHS|PYTHONPATH|LD_LIBRARY_PATH|PYTHONHOME|PYTHONSTARTUP)='   # 0
```

If it prints more: `unset` them. The wrapper's `check`/`refuse` exit 3 when it finds the guard env without
`SERVER_LOCK_DIR` and names the variables to unset.

## Exit codes

`0` ok, `1` drift / gaps / error / hand edit, `2` usage or configuration (no URL, no token, bad config), `3`
refused (locked, mentions, 403/409), `4` offline (API unreachable; writes refused, reads use the cache with
`STALE`), `97` live-path guard.

## Read

| Command | What |
|---|---|
| `inventory list hosts\|groups\|services\|exceptions [--group G] [--json]` | tables or JSON; hosts: `NAME GROUP STATE IP ENTITY_TYPE RAM DISK` (0.2.0; RAM / DISK as in `Server-Groups.md`, e.g. `14.4 GiB`, `2x 4 TB + 500 GB`; `-` unknown, `null` in `--json`) |
| `inventory get HOST` | one host (name or alias) as JSON |
| `inventory export [--out FILE] [--allow-stale]` | the whole inventory (`msm-snapshot/2`); offline, `--out` writes the cache only with `--allow-stale` (STALE) |
| `inventory mentions TERM` | every record naming TERM (rw token) |
| `inventory gaps [--host H] [--json]` | gap report; exit 1 while gaps exist |

## Write (every value needs a source)

| Command | What |
|---|---|
| `inventory create HOST --file doc.json` | `POST /v1/hosts` (host wire form, no name); LOCKED by default |
| `inventory set HOST key=value... [--file F] --source KIND:REF` | `PATCH`; `attributes.<k>=...`; values are JSON scalars when they parse (`8080`, `true`, `null`), else text |
| `inventory set HOST vault_row.cells.<Column>=TEXT... --source KIND:REF` | unreleased 0.2.2: `PATCH /v1/hosts/HOST/vault-row`; TEXT is always text, `null` removes the cell ([API](api.md#generated-file-text-of-a-host-issue-14)) |
| `inventory set HOST artifacts.<artifact>.comment_before=LINE\|JSON-LIST\|[] --source KIND:REF` | unreleased 0.2.2: `PUT /v1/hosts/HOST/artifacts/<artifact>`; one line, a JSON list of lines (`'["# h1 ...", "# ..."]'`), or `[]` to clear (an empty value, e.g. an unset shell variable, is exit 2). One `set` writes host fields, the vault cells or one artifact's comments - a mix is exit 2; a key given twice (two pairs, or a pair and the same key in `--file`) is exit 2, the message names the key |
| `inventory service add\|set\|delete NAME [key=value...] [--file F] [--source KIND:REF]` | services (`set` needs `--source`); a key given twice - two pairs, or a pair and the same key in `--file` - is exit 2 and the message names the key (also for `set`) |
| `inventory import --initial --from-files KEY=PATH... [--dry-run --out snap.json] [--replace] [--import-at UTC]` | the one-time import (G12); KEY = `ssh_config`, `ssh_sudo`, `lock_dir`, `llm_registry`, `server_groups` (missing keys come from the config) |
| `inventory diff --from-files KEY=PATH...` | drift between the database and the files; exit 1 + one `path change` line per drift. A PRE-switch check (the freeze proof before G12/G14), see below |
| `inventory rename OLD NEW [--alias A=B...] [--secret-refs keep\|rename]` | rename flow (sync first; regenerate with `renames`; prints the API follow-ups and the `### OLD` vault headings) |
| `inventory delete HOST [--force]` | delete flow ([decommission](decommission.md#the-delete-flow)) |

`--source` refs: `vault:Projects/Server-Groups.md#<heading>:L<n>`, `skill:<name>/references/<file>#<heading>`,
`notes:...`, `survey:<host>@<UTC>`, `import:<artifact>`, `owner:<date>`, `api:...`, `derived:...` (`at` = now).
`set` is a read-modify-write without a revision check (B12-F1): two concurrent `set`s of the same host - last
one wins.

`diff` after the switch (P2-D7 B6): `diff` builds a snapshot from the 5 files and compares it with the database
(`POST /v1/import/diff`). The files cannot carry population facts (hardware, os, storage, interface ifname /
mac, device_hostname, attributes) or lock bookkeeping (`lock.lock_seq`, `lock_audit[].source`), so once the
database is the source of truth `diff` reports all of them as drift (exit 1) by design. The post-switch
equality proof is the generators: `inventory generate all --out-dir DIR`, then `cmp` each file in DIR with the
live artifact (all equal = the files are exactly what the database renders).

## Population (A2)

| Command | What |
|---|---|
| `inventory extract-notes --vault FILE [--skills DIR] --out proposals.json` | structured notes -> `msm-proposals/1`; secret-looking lines are skipped (line numbers printed) |
| `inventory ingest proposals.json [--dry-run] [--select ID...]` | write reviewed proposals with their sources; always dry-run first |
| `inventory survey-ingest HOST FILE [--dry-run] [--prefer survey]` | `msm-survey/3` lines of one host -> one `PUT /v1/hosts/HOST/facts` (hardware, os, storage, disks as one list replace, interfaces); refused (exit 2, nothing written) for a `msm-survey/1` or `msm-survey/2` file (scripts before 0.2.0) and unless the stored primary IP is among the addresses of the surveyed non-virtual interfaces and a stored `device_hostname` equals the surveyed one (P2-D7 B1, R5; an identity resting on the IP alone prints a `notice:`); skipped lines are listed as `L<n> (<reason>)`, never by value; conflicts reported, overwritten only with `--prefer survey` (every conflict of the file); per-field choices: `ingest proposals.json --select` ([population](population.md) section 4); a disk list of notes values only is replaced by the measured disks (`set disks = ...`) when every notes disk gets a measured disk with a size, else one `conflict disks` (P2-D8 R2) |

Procedure: [population](population.md).

## Lock

| Command | What |
|---|---|
| `inventory lock status` | local and database state per host |
| `inventory lock unlock HOST --task T --authorization TEXT` | needs the API; one-line texts; offline -> exit 4, nothing written |
| `inventory lock relock HOST\|--all [--reason R]` | works offline (queued) |
| `inventory lock sync` | finish a purge, replay queued relocks, push audit lines, relock DB-only unlocks, regenerate; the cron job `msm-lock-sync` (every 15 min, no agent) runs exactly this. Without an audit cursor it sets the cursor to EOF once switched and when the database holds every audit.log line, else exit 1 with the reason (`migration not switched` / the missing count) and `audit-reconcile` |
| `inventory lock audit-reconcile [--apply]` | push local audit lines the database lacks, reset the cursor (report only without `--apply`) |

`server-lock unlock|relock|add` (the wrapper) call the same lockops. Rules: [lock model](lock-model.md).

## Generate (D2, A1, c2-p2)

`inventory generate ssh-config|ssh-sudo|lock-registry|llm-registry|server-groups|all (--out-dir DIR | --live
[--adopt] [--overwrite-hand-edits])`. `--out-dir` writes into an existing directory; `--live` writes the
configured paths and needs `allow_live_write: true` (from G14 step 5). Every successful API write of any command
(create/set/service/import/rename/delete/lock/ingest/survey-ingest) and every `sync` regenerate all 5 artifacts
(with `allow_live_write`; otherwise the notice `not regenerated (allow_live_write=false)`).

Hand edits: `state_dir/generated.json` holds the sha256 of the last content written or adopted per artifact. SSH
config, ssh-sudo and servers.yaml: a different on-disk hash refuses that artifact (exit 1 `hand-edit detected`,
the others continue) until `--overwrite-hand-edits`; `--adopt` records the current files once (G14). The
registry is never refused (LOCKED-wins merge). Server-Groups.md: each group's table is a block
`<!-- msm:begin group=<g> sha256=<hex> -->` ... `<!-- msm:end group=<g> -->`; a body whose hash differs from its
marker refuses the file; headings, intros and `### host` prose stay hand-written. A legacy table (no markers) of
a known group - the vault file before the switch, or a block whose two marker lines were removed - is replaced
only when its columns and rows equal the database rows; otherwise the file is refused (B12-F4) with
`legacy table of group <g> differs from the database rows` and the remedy: re-import before the switch (runbook
G12, `inventory import --initial --replace`) or edit the table to the database rows; `--overwrite-hand-edits`
replaces the table and drops the vault text the database lacks (lossy, named last). A vault IP/User note that is
blank or ends in whitespace cannot survive the markdown cell and refuses the render with
`group <g>: a vault <IP|User> note must not be blank or end in whitespace` (never bypassed by
`--overwrite-hand-edits`). Known limit: `--overwrite-hand-edits`
cannot repair a block whose body is no longer a table - fix such a block by hand (restore the marker lines and a
table body, or delete the block and its markers so the group's section gets a fresh block), then regenerate.
RAM and Disk columns (0.2.0, P2-D8): `RAM` and `Disk` are derived like Host / IP / User (from `hardware.memory_mb`
and the host's disks, e.g. `9.6 GiB` and `2x 4 TB + 500 GB`, `-` unknown; never read from the stored cells) and
are formatted and appear only in a group whose vault columns name them. Enable them per group AFTER the 0.2.0 lib upgrade (so the
upgrade's `generate all --out-dir` + `cmp` check stays equal): `PUT /v1/groups/<g>` with `vault.columns` =
`["Host", "IP", "User", "RAM", "Disk", ...the group's other columns]`; the next generation (or `msm-lock-sync`)
rewrites only that group's block.

Every write is atomic (`msm_inventory/atomic.py`): symlinks and non-regular targets refused, tmp file in the same
directory, fsync, mode/owner kept, backup to `state_dir/backups/<artifact>/` (`backups/` and every
`<artifact>/` 0700 - an existing `backups/` is tightened on the next backup -, files 0600, last 10; never the
pre-switch copy), `os.replace`, fsync of the directory; identical content -> `unchanged`.

## Migration switch (c3-a1)

| Command | What |
|---|---|
| `inventory migration status` | prints `switched: true\|false` |
| `inventory migration switch` | false -> true; G14 step 8 ONLY, after the verification |
| `inventory migration unswitch --authorization TEXT` | true -> false, audited; part of `install.py --rollback` ([deploy runbook](deploy-runbook.md#unswitch)) |
