# Decisions

Binding owner decisions (D1-D13) and plan alignment answers (A1-A3). Real host names, addresses, users,
paths of the owner's NAS exports and secret names are deliberately not recorded here (public repository).

| ID | Decision |
|---|---|
| D1 | Storage: the live PostgreSQL data dir sits on an NFS share of the cluster's storage host (static NFS PV, `Retain`, hard mount). A nightly consistent `pg_dump` goes to the same folder, so the host's existing per-app archive always holds a consistent copy. No other backup system. No server data in GitHub. |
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
