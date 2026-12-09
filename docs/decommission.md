# Decommission a server (A3, D11; plan 1.6 Delete, 1.7 r10; c3-a1)

Owner rule: removal = no traces. Deleting a host removes all its rows and history from the database (ON DELETE
CASCADE), strips it from every other record and from every local file; older dumps, tars and the pre-switch copy
are purged as explicit steps below.

Related: [API delete](api.md#delete-a3-d11-b8-d1-b10-d1-b12-d1) · [lock model](lock-model.md) ·
[backup and restore](backup-restore.md).

## 1. Review the mentions

`inventory delete HOST` (without `--force`) lists every other record that still names the host (lock exception
lanes, group notes, free text, artifact entries, services, doc links) and refuses (exit 3). `inventory mentions
HOST` shows the same list. Decide per record; a shared exception (e.g. a review exception naming two LLM hosts)
loses only this host's lane, not the whole exception.

## The delete flow

`inventory delete HOST --force` (lock model rule 10):

1. `inventory lock sync` must succeed (else exit 4, nothing changed);
2. `state_dir/pending-purge.json` (0600) records the terms (name + aliases);
3. `DELETE /v1/hosts/HOST?force=true`: one transaction - the host's rows go, lanes are stripped, artifact names
   and endpoint URLs are removed, free text is scrubbed to `removed-host` (only rows written while the name was
   the host's; an older mention of the same word stays and the delete answers 409 `unscrubbable-mentions` - edit
   or remove that record first), host-less journal rows that name it are purged;
4. under the lock flock: `audit.log` is rewritten without the lines whose host or aliases contain a term (atomic,
   no backup), the audit cursor moves to the new EOF, the host's queued relocks are dropped (notice without the
   name);
5. all 5 artifacts are regenerated with `allowed_removals` = the terms;
6. artifact backups (`state_dir/backups/**`) and the offline cache that contain a term are deleted, the cache is
   refreshed - never the pre-switch copy: it only gets the notice `pre-switch copy retains mentions in <n> files
   (docs/decommission.md)`;
7. verify: API mentions = 0 and a local scan (registry, audit.log, 5 artifacts, queue, cache, backups) = 0, then
   `pending-purge.json` is removed.

A failure after step 3 leaves `pending-purge.json`; the next `inventory lock sync` finishes steps 4-7. Afterwards
`inventory mentions` for every former name of the host is empty (names from rename history included).

## 2. Follow-ups outside the inventory

- Secret store: remove the host's secret NAMES (`hermes_secrets.py`), known_hosts entries, provider keys.
- Vault: the `### HOST` prose and the host's notes folder are hand-written - delete them by hand.
- Skills / memory: remove the host from the homelab-host-lifecycle and server-godfather references.

## Dumps and tars

Older nightly dumps (`msm-*.dump` on the backup PV) and node-a's monthly per-app tars still contain the host. They
are purged on purpose, with an owner unlock of node-a (task `server-inventory-decommission-<host>`):

1. list the dumps/tars that predate the delete (`backup_run` rows / file dates);
2. delete them, or restore each dump into a scratch database, delete the host there with the same API flow, dump
   again (sha256 file) and replace the old dump; then drop the scratch database;
3. relock node-a alone, `check node-a` = 3.

## Pre-switch copy

The G14 pre-switch copy (`/opt/data/server-management/pre-switch/<UTC>/`: the 5 original artifacts, both original
tools, `manifest.json`) still names every host that existed before the switch. Neither backup rotation nor the
delete flow touches it, because it is the unswitch's only backup. Purge it explicitly once the owner declares the
switch final:

```bash
hermes/install.py --drop-pre-switch /opt/data/server-management/pre-switch/<UTC>
```

It removes the directory only when it verifies against its manifest. After that, an unswitch is impossible.

## Scrub a name from free text

Mentions the delete could not scrub (older rows, 409 `unscrubbable-mentions`) and prose outside the inventory are
edited by hand: `inventory mentions NAME` lists them; change each record through the API (`inventory set ...
--source owner:<date>`) or delete it; vault prose by hand. Repeat until `inventory mentions NAME` is empty and a
local `grep -ril NAME` over the generated files, the state dir and the vault returns nothing.
