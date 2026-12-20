# Decisions

Binding owner decisions (D1-D13) and plan alignment answers (A1-A3). Real host names, addresses, users,
paths of the owner's NAS exports and secret names are deliberately not recorded here (public repository).

| ID | Decision |
|---|---|
| D1 | Storage: the live PostgreSQL data dir sits on an NFS share of the cluster's storage host (static NFS PV, `Retain`, hard mount). A nightly consistent `pg_dump` goes to the same folder, so the host's existing per-app archive always holds a consistent copy. No other backup system. No server data in GitHub. 2026-12-20 (owner): changed from nightly to weekly (Sunday 03:30 UTC); keep 14. |
| D2 | The DB is the full source of truth. Local files (SSH config, ssh-sudo host table, server-lock registry) are generated from it: byte-for-byte reproducible for the current content (import, generate, diff = empty), atomic, with backup. |
| D3 | Lock: unlock/relock go through the API into the DB, then the local registry file is regenerated at once. Cluster down: the last generated file stays enforced, unlock is impossible, relock always works locally and is queued for the DB. Only the Hermes write token changes lock state. Enforcement (`server-lock check`, SSH `Match exec` guard, ssh-sudo) stays local and unchanged. |
| D4 | Access: standing lock exception `server-inventory-api`; Hermes calls the API over HTTP (LAN LoadBalancer only) with a bearer token from the Hermes secret store (`SERVER_MANAGEMENT_API_TOKEN`). No kubectl, no SSH, no other cluster service under it. |
| D5 | Editing: REST API with OpenAPI docs + a Hermes CLI. Grafana = read-only dashboards through a read-only DB user. |
| D6 | PostgreSQL 18, one pod (StatefulSet, 1 replica), official image pinned by tag + digest, JSONB for future fields, versioned SQL migrations. |
| D7 | Content: everything (groups + usage rules, hosts + aliases, interfaces, access refs, lock state + exceptions + audit, hardware/OS, storage, roles, services/endpoints, LLM server records, history, links). Never secret values; the API and DB reject secret-shaped values. Extensible via `entity_type` + JSONB `attributes` + migrations. |
| D8 | Public repo with placeholders only; CI guard against real LAN values; live values via an external values file + `apply.sh`. |
| D9 | Image `ghcr.io/eltabaco/mr-server-management-api` built by GitHub Actions, version from git tags, pinned by digest in values. |
| D10 | Grafana datasource + "Server Inventory" dashboard in a separate PR to `ElTabaco/mr-do-observer`, merged only after the app is deployed. |
| D11 | Hard delete: removing a server deletes all its rows and history (`ON DELETE CASCADE`); purging older dumps that still contain it is a decommission step. |
| D12 | Phase 1 builds and tests everything without server access; Phase 2 deploys after the owner's unlock. |
| D13 | The orchestrator may merge the PR in the same session. |
| A1 | `servers.yaml` and the vault group tables are generated from the DB too (vault: one marked block per group, hand-written prose stays). Import is a one-time migration plus a drift diff, never a recurring merge. |
| A2 | Population of every host is mandatory in Phase 2: first from existing notes, each value with its source; then read-only surveys per host (one unlock each); a gap report lists what is still unknown. |
| A3 | `inventory delete <host>` lists every record that still names the host and refuses without `--force`; with `--force` the host is removed from them (a shared exception loses only that host's lane). Rename is a real rename that keeps history. |

## Engineering decisions (B1 rework)

- **dev-postgres pins.** `scripts/dev-postgres.sh` installs six exact `.deb` versions whose sha256 values are
  pinned in the script; the pins, reviewed in git, are the trust root (no unsigned Release/Packages index is
  trusted, every download is HTTPS-only including redirects). Accepted mix: server/client 18.7 with PGDG's
  `libpq5` 19.0 (backward compatible; PGDG ships it so; psycopg-binary bundles its own libpq). Updating =
  edit the pins deliberately; a pin that left the pool fails the install closed.
- **Hashed locks.** `requirements/*.lock` pin every transitive dependency with hashes (`--require-hashes`).
- **Leak guard scope.** Owner-specific names are never put in the public CI script (that would publish them);
  the local denylist + hooks cover them, CI covers generic private-address and naming patterns only.

## Engineering decisions (B3 rework)

- **App roles are LOGIN without a password.** 0004 creates `msm_app`, `msm_grafana`, `msm_backup` as
  `LOGIN PASSWORD NULL` (not `NOLOGIN`): no login is possible until the migrate runner sets a SCRAM verifier,
  and pg_hba never trusts them. The runner forces `NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION
  NOBYPASSRLS` and drops every role membership except `msm_backup` -> `pg_read_all_data` on EVERY run, so a
  role that existed before (created by hand or by a chart) is corrected too.
- **Lock state has a DB barrier.** `host_lock.state`, `unlocked_*` and `lock_seq` change only through
  `msm_lock_change()` (SECURITY DEFINER), which writes the `lock_audit` row and sets `lock_seq` to its `seq` in
  the same transaction. `msm_app` may insert a LOCKED row and edit `extra`/`extra_order` only; a trigger refuses
  any state or `lock_seq` change without an audit row of that host, for every writer.
- **Audit history is append-only for the app.** `msm_app` has SELECT + INSERT on `lock_audit`; rows of a
  deleted host (`host_id` NULL) are removed only by `msm_purge_audit_mentions(terms)`, which refuses while a
  term is still a host name or alias. Sequences are USAGE + SELECT only (no `setval`), `backup_run` is
  read-only for the app, and TEMP on the database is revoked from PUBLIC.
- **Mentions are catalog-driven.** `msm_find_mentions` scans every text, varchar, text[], json(b) and inet
  column of every public table (`msm_mention_columns()` reads information_schema), minus an explicit list of
  checksums, natural keys and closed enumerations. A host name also matches in FQDN form (`<name>.lan`,
  `<name>.<domain>`); IPv4 terms keep the strict rule (192.0.2.1 never matches 192.0.2.10).
- **Provenance is complete.** Every set fact needs a source on INSERT and UPDATE (an UPDATE cannot drop it),
  and a source key without a set fact is refused. `service.kind` is a classification, not a fact, so renaming
  an entity type cascades into services.

## B4B5 rework

- **The secret guard runs in linear time.** No rule has nested quantifiers. Identifiers, paths, PEM headers
  and `sk-` keys are checked by splitting. Values over 1 MiB are refused outright, and a run over 256
  characters is never exempt. Tests time 10k-character worst cases at under 50 ms each, in Python and in
  PostgreSQL.
- **Credentials in URLs and headers are secret-shaped.** `://user:pass@` and `Authorization: <scheme> <x>`
  are refused. So are the key phrases `ssh_key`, `signing_key`, `encryption_key`, `master_key`,
  `database_url`, `connection_string`, `proxy_authorization`, `http_authorization` and
  `authorization_header`, plus the tokens `pw`, `pin`, `otp`, `psk` and `dsn` and the word `passcode`. The bare
  key `authorization` stays allowed, because it is server-lock's approval text in audit.log.
- **Comment lines keep their `#`.** Every stored comment line must start with `#`; this holds for group SSH
  comments, `comment_before` and every artifact-text slot except `ssh_config.defaults`. The defaults slot
  must be `Host *` followed by `    Keyword value` lines with an allowlisted option. validate.py, snapshot.validate
  and the DB CHECKs enforce the same rule.
- **SSH config layout is data.** `host_group.ssh_blank_after_comment` (snapshot `groups[].ssh_blank_after_comment`,
  default true) records whether a blank line separates a group comment from its first host, so a
  regeneration is byte-identical. A trailing blank line at the end of the file is refused.
- **Mentions are matched on decoded JSON strings.** `msm_find_mentions` matches json(b) columns on their keys
  and string/number leaves (`msm_json_strings`), not on the serialized text. A name after an escaped newline
  or tab is therefore found. A `.` before a host name counts as a boundary (`nas.<name>.lan` is a mention).
  IPv4 terms keep the strict leading rule.
- **servers.yaml refuses anchors, aliases, merge keys, explicit document markers and nesting deeper than 64.**
  Any value that cannot be constructed raises ParseError with its line.

## B17 follow-ups (T52 carries these into the runbook)

- **Unlock texts are one line after the switch (B17:j1).** Existing audit lines keep multi-line `task` /
  `authorization` values as data (B16-D1), but a NEW unlock through lockops or `POST .../lock/unlock` accepts a
  single-line task and authorization only (exit 2 / 422; the host stays LOCKED). The registry value
  `unlocked_by_text` stays single-line too.
- **The journal-text cap counts line feeds (B17:j2).** `msm_journal_text` (0002) and
  `validate.check_journal_text` both cap the whole value at 2000 characters, line feeds included.
- **The installer's PyYAML (B17:n2).** Run `hermes/install.py` with the base interpreter and install the
  hash-pinned `requirements/cli-yaml.lock` into the install root's venv (the command the installer prints).
  When install.py runs from another venv, the installed tools depend on that venv's site-packages
  (`msm-base.pth`) and stop working when it is removed or rebuilt.
- **Migrations are frozen from the first deployment on (B17:n5).** Until G14, 0001-0004 may still be edited in
  place (a development database is then recreated: `migrate` refuses a changed checksum). After the first
  deployment every schema change is a new numbered file; an in-place edit stops the API at start.

## B18 follow-ups (T51/T52 carry these into README and runbook)

- **No real NFS directory in the public repository (B18-D1, B18:c1).** Plan section 0 wins over the example of
  plan 1.12: `kubernetes/chart/values.yaml` keeps `PENDING(deploy)` placeholders, `kubernetes/apply.sh` has NO
  default `VALUES_FILE` (unset -> exit 1 before anything runs). The deploy-time values file lives outside the
  repository (README "Where real values live"; e.g. `/opt/data/server-management/deploy/values-production.yaml`,
  mode 0600, a backed-up copy in the `deploy/` folder of the app's NFS directory) and reaches Argo CD only as
  `spec.source.helm.valuesObject` written at deploy time (G-phase), never committed. `check-no-real-values.sh`
  refuses any NFS export path below the srv/nfs root; the local leak denylist carries the real path terms through a local
  `*.terms` source (`leak-guard.py build --from ... deploy.terms`), so a rebuild keeps them. Commits made before
  this decision still contain the path in their diffs; the pre-push range scan reports them (T55 decides).
- **Registry credentials never in argv (B18:v1, v2).** `scripts/image-version.sh` gives curl the credential AND
  the pull token through `--config -` on stdin; a credential with a double quote, backslash or line break is
  refused; the registry URL must be https (plain http only for 127.0.0.1 / localhost test registries).
- **Image (B18:d1-d3).** No `# syntax=` frontend line; the runtime venv has no pip and the base image's pip is
  removed; `HEALTHCHECK` calls `/livez` on 127.0.0.1:8080 (outside Kubernetes; the chart's probes rule inside).
- **Lock fallbacks (B18:k1, l1).** The wrapper's core-relock fallback passes `relock HOST` / `relock --all` only
  (wrapper options such as `--reason` dropped). A queued relock ts more than 120 s in the future or a stored
  unlock time that is no UTC second gives the route's now instead of 422 (a malformed ts is still 422).
- **Survey / ingest (B18:s1).** VPN / overlay interfaces (tun, tap, wg, tailscale, zt, cilium, nodelocaldns) are
  counted in `other`; `attributes.<key>` proposals need a `[a-z0-9_]{1,64}` key.

## Where the decisions are documented (T52)

| Decision / note | Document |
|---|---|
| D3 / c2-p1 no break-glass, relock offline; B14-D2 relock resolution; B9-D1 exception authorization; c4-a1 D4 exception after unswitch | [lock model](lock-model.md) |
| A1 single master, field ownership (s5), provenance (c2-e5, B7-N4), T23-FFIX-1/2 import rules, T24B-FFIX-1/3 entity types and LLM endpoint services, extensibility recipe | [data model](data-model.md) |
| B7-N1 unswitch route, B7-N2 aliases rename-only, B7-N3 export per request, B7-N5 `--replace` semantics, B8-D1 / B10-D1 / B12-D1 / B12-F5 force-delete scrub, B12-F3 OpenAPI without securitySchemes, `/metrics` exposure | [API](api.md) |
| c3-e1 never-export rule, B12-F1 read-modify-write `set`, B12-F4 Server-Groups block repair, B17-n1 cron name `msm-lock-sync` | [CLI](cli.md) |
| D1 dump + monthly tar, restore drill | [backup and restore](backup-restore.md) |
| D11 delete flow, dumps/tars purge, `install.py --drop-pre-switch` (c3-a1) | [decommission](decommission.md) |
| G01-G20, G14 order (c2-e4), Unswitch + retry (c3-a1, c4-e1, c4-e2, c4-e3, c4-e5, c4-e6), B17:j1/n2 | [deploy runbook](deploy-runbook.md) |
| B18-D1 deploy-time values file outside the repository, every value | [README](../README.md#where-real-values-live) |

