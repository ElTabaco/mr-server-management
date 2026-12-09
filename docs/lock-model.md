# Lock model (plan 1.7; D3, D4, e1, e6, s1, c2-e2, c2-p1, c3-a1)

The owner's server-lock stays the enforcement point: `server-lock check|refuse|status|review-endpoint`, the SSH
`Match exec` guard and ssh-sudo read only the LOCAL registry file (`<lock_dir>/registry.yaml`). The database
holds the same lock state plus the complete audit (`lock_audit`); the local registry is regenerated from it.
Every host is LOCKED by default (`lock.default_state = "LOCKED"`, writable by migrations only).

Data: [host_lock and lock_audit](data-model.md#lock-tables) · routes: [API lock](api.md#lock) · commands:
[CLI lock](cli.md#lock) · deploy: [deploy runbook](deploy-runbook.md).

## Invariants (each has a test)

1. **Enforcement unchanged.** `hermes/server-lock` execs the owner's ORIGINAL program (`server-lock-core`, a
   byte-identical copy made by the installer) for every command except `unlock`, `relock` and `add`. For `check`,
   `refuse` and a missing subcommand EVERY outcome other than a successful exec is exit 3 (LOCKED): core
   missing or not executable, exec error, the test-guard precondition, any exception (c3-e1, the guard blocks
   only on exit 3).
2. **One mutex.** Every write to `registry.yaml` or `audit.log` - core, lockops, generate, sync, purge - holds
   `fcntl.flock(<lock_dir>/.lock, LOCK_EX)` and reads the CURRENT local file inside the lock.
3. **LOCKED wins.** Per host: a pending relock -> LOCKED; local LOCKED -> LOCKED; local UNLOCKED + DB LOCKED ->
   LOCKED; local UNLOCKED + DB UNLOCKED for the same task -> UNLOCKED (local values kept); any other mismatch ->
   LOCKED; host absent locally -> LOCKED. No generation, sync or regeneration turns a locally LOCKED host
   UNLOCKED.
4. **Only `unlock` unlocks.** `server-lock unlock HOST --task T --authorization TEXT` (or `inventory lock unlock`)
   first replays the relock queue, then under the flock calls `POST /v1/hosts/{name}/lock/unlock`; only after a
   200 it writes exactly that host UNLOCKED (atomic) and appends the local audit line (`source: api`, `seq`).
   API failure -> nothing written, exit 4 `unlock impossible offline`. API success + local write failure ->
   the host stays LOCKED locally and the next sync relocks the database. Task and authorization are one line
   each (B17:j1; multi-line values of OLD audit lines stay data, B16-D1).
5. **Relock works offline.** Under the flock: LOCKED in the current file, atomic write, audit line, queue entry
   (`state_dir/queue/relock.jsonl`, monotonic `qseq`, carrying the local line's ts); release; then the API
   relock. API failure -> exit 0 with a `QUEUED` warning. Host resolution equals the live tool: name, alias, IP,
   case-insensitive, `user@host`, `host:port` (B14-D2). The wrapper's fallback when its library or sibling
   config is unusable is the core's own relock with `relock HOST` / `relock --all` only (B18:k1).
6. **Sync** (`inventory lock sync`, the no-agent cron job `msm-lock-sync`, every 15 min), in this order:
   (a) finish a pending purge (`state_dir/pending-purge.json`, delete flow steps 4-7); (b) replay queued relocks
   in `qseq` order - a 404 drops the entry with `dropped queued relock qseq=<n> (host deleted)` (no name), other
   errors keep it; (c) push audit lines after the cursor; (d) every host UNLOCKED in the database but LOCKED
   locally -> API relock (`by: lock-sync`); (e) regenerate all 5 artifacts. Order = DB `seq` / local `qseq`,
   never clocks. A queued ts more than 120 s in the future, or an unlock time that cannot be read, gives the
   route's own time instead of a refusal (B18:l1).
7. **Floors.** The registry generator refuses output that lacks a name of the current local file unless that
   name is in `allowed_removals` (delete flow) or a key of `renames` (rename flow); new names must be LOCKED;
   `default_state != LOCKED` -> refused.
8. **audit.log is a local journal**, never generated, appended only under the flock by the core and lockops.
   The single rewrite is the delete purge. The database `lock_audit` is the complete record (natural key =
   sha256 of the canonical line + `:n`).
9. **Audit cursor** `state_dir/audit-cursor.json` = `{dev, ino, offset, prefix_sha256}`: a push sends only complete
   lines after `offset` and advances the cursor per acknowledged batch. Inode changed, file shorter or prefix hash
   different -> nothing is pushed, exit 1 `audit-cursor-mismatch`; `inventory lock audit-reconcile [--apply]`
   pushes the lines the database lacks (hosts it knows only) and sets the cursor to EOF. No cursor yet (the
   first sync after the switch, G14 step 9): when `migration.switched` is true and the database already holds
   every complete audit.log line, the sync sets the cursor to EOF itself (`audit cursor set to the end of
   audit.log` on stderr, `pushed: 0`); when any line is missing it pushes nothing, writes no cursor and exits 1
   with `no audit cursor and <n> audit.log line(s) the database lacks` -> `audit-reconcile` (report), then
   `--apply`. Before the switch (or after an unswitch, which archives the cursor) the sync never sets one
   (exit 1 `no audit cursor (migration not switched)`).
10. **Delete flow** (`inventory delete HOST --force`): see [decommission](decommission.md#the-delete-flow).
11. **Rename flow** (`inventory rename OLD NEW`): sync must succeed, API rename, regenerate with `renames`;
    old-name audit lines stay (history, before the cursor).
12. **Outage - no break-glass (accepted, D3).** While the cluster or the API is down, unlock is impossible for
    everyone using the tooling, relock works offline and is queued, and `check` keeps enforcing the last
    generated registry. The tooling offers no bypass. This is the owner's decision (D3, c2-p1), not a gap.
13. **Wrapper switch.** `unlock`/`relock`/`add` go to lockops (`add` -> `POST /v1/hosts` with LOCKED defaults +
    regeneration; offline `add` -> exit 4, safe because unknown hosts are LOCKED).

## Who can change lock state

Only the API's lock routes change `host_lock` (any `lock` key in a host write is 422), and only with the rw token
(Hermes secret store `SERVER_MANAGEMENT_API_TOKEN`, standing exception `server-inventory-api`, D4). The database
enforces it too: `host_lock` changes only through `msm_lock_change` with a new audit row; the Grafana role is
read-only. Exceptions (`lock_exception`) need a non-blank authorization text for create, update and revoke
(`DELETE /v1/exceptions/{id}`), each journaled as `exception-add` / `exception-update` / `exception-remove`
(B9-D1).

## Local files

| File | Written by | Meaning |
|---|---|---|
| `<lock_dir>/registry.yaml` | core, lockops, `generate`/`sync` (flock) | the enforced state; generated from the DB with rule 3 |
| `<lock_dir>/audit.log` | core, lockops (flock, append) | local journal, pushed to `lock_audit` |
| `<lock_dir>/.lock` | - | the flock |
| `state_dir/queue/relock.jsonl` | relock | queued relocks for the API |
| `state_dir/audit-cursor.json` | sync | push position |
| `state_dir/pending-purge.json` | delete flow | terms of a delete whose purge is not finished (0600) |
| `state_dir/generated.json` | generate | sha256 of every artifact written or adopted (hand-edit detection) |
| `state_dir/cache/snapshot.json` | reads | offline cache (`STALE` warning) |
| `state_dir/backups/<artifact>/` | atomic write | last 10 versions per artifact (`backups/` and `<artifact>/` 0700, files 0600) |

## Unswitch and the D4 exception

The unswitch (`install.py --rollback`, [deploy runbook](deploy-runbook.md#unswitch)) restores the pre-switch
registry byte for byte, which does not contain the G13 exception `server-inventory-api`. During and after an
unswitch `server-lock status` therefore no longer shows the D4 exception (c4-a1); enforcement is not affected (the
exception is not SSH). It returns with the G13 retry. Unlocks made after the switch are revoked by the restore
(the copy is all-LOCKED).
