# API (`msm_api`, port 8080; plan 1.6, D4, D5)

FastAPI service behind the LoadBalancer `mr-server-management-api` (LAN only, plain HTTP). Interactive docs at
`/docs`, the schema at `/openapi.json` (committed as [openapi.json](openapi.json); a test fails when it is stale).
Data shapes: [data model](data-model.md); lock rules: [lock model](lock-model.md); configuration: [README](../README.md#api-container-python--m-msm_apimain-port-8080).

## Authentication

| Path | Token |
|---|---|
| `GET /livez` | none (process alive) |
| `GET /health` | none (database reachable + migrations at head; 503 `{"db": "down"}` until then) |
| `GET /metrics` | none (Prometheus; cached 10 s) |
| `/docs`, `/openapi.json` | none |
| `/v1/*` | `Authorization: Bearer <token>`: the ro token for GET/HEAD only (403 otherwise), the rw token for everything; missing/unknown -> 401; compared with `hmac.compare_digest`; headers never logged |

Hermes uses the rw token from its secret store (`SERVER_MANAGEMENT_API_TOKEN`) under the standing exception
`server-inventory-api` (D4: HTTP to the LoadBalancer IP/port only). The token is checked before any body byte is
read, then the size cap `MSM_API_MAX_BODY_BYTES` (413). `/metrics` publishes `msm_http_requests_total{method,
route,status}`, `msm_hosts{group}`, `msm_hosts_unlocked`, `msm_last_backup_success_timestamp_seconds`,
`msm_db_up`, `msm_gaps_total` - unauthenticated, so group names, the UNLOCKED count and the last backup time are
visible to anyone who reaches port 8080 (B7-N4; the NetworkPolicy limits that to the LAN CIDRs and ns
monitoring). The committed OpenAPI document has no `securitySchemes` and lists no 401/403/404/409/413 responses
(B12-F3); the rules above are authoritative.

## Errors

422 `invalid-request` with the JSON path of each issue (pydantic + `validate.py` + secret guard, before the
database is touched; values are never echoed); 404 `{"error": "host-not-found"}`; 409 with a named error
(`name-taken`, `relock-first`, `secret-refs-decision`, `mentions`, `reserved-name`, `unscrubbable-mentions`,
`exists`, `concurrent-edit`); 413 body too large; 500 `lane-drift` (rename rolled back).

## Endpoints

| Method + path | Token | What |
|---|---|---|
| `GET /v1/export` | ro | the whole inventory (`msm-snapshot/2`) |
| `GET /v1/gaps` | ro | gap report per host (missing required facts, values without a source, open conflicts) |
| `GET /v1/hosts[?group=&entity_type=]`, `GET /v1/hosts/{name}` | ro | hosts (by name or alias) |
| `POST /v1/hosts` | rw | create: LOCKED + an `add` audit row; artifact entries `lock_registry` + `server_groups` always, `ssh_config` with an SSH access, `ssh_sudo` with a `sudo_secret_ref`; sort_order = group max + 10 |
| `PUT` / `PATCH /v1/hosts/{name}` | rw | change fields; any `lock` key -> 422; an alias change -> 422 `use-rename`; a group change renumbers sort_order; access changes add/remove artifact entries (B7-D1) |
| `PUT /v1/hosts/{name}/facts` | rw | hardware / os (merged), storage / disks (each a full-list replace; 0.2.0: `disks` = `[{name, model, size_bytes > 0, kind: ssd\|hdd\|nvme\|sd\|emmc\|usb\|unknown, transport, rotational: bool, sources?}]`, at least one value per disk, a device name at most once) / interfaces in ONE transaction (survey ingest, notes fill); anything else 422 `invalid-facts` |
| `POST /v1/hosts/{name}/rename` | rw | rename (below) |
| `DELETE /v1/hosts/{name}[?force=true]` | rw | delete (below) |
| `GET /v1/mentions?term=` | rw | every record naming a term: `[{table, row, field, kind: structured / free_text / history}]` |
| `GET/POST /v1/groups`, `GET/PUT/DELETE /v1/groups/{name}` | ro / rw | host groups |
| `GET/POST /v1/entity-types`, `GET/PUT/DELETE /v1/entity-types/{name}` | ro / rw | entity types (extensibility) |
| `GET/POST /v1/services`, `GET/PUT/DELETE /v1/services/{name}` | ro / rw | services (k8s apps, endpoints, MetalLB `lb_ip`) |
| `GET/POST /v1/doc-links`, `GET/PUT/DELETE /v1/doc-links/{link_id}` | ro / rw | links to vault notes / repos |
| `GET/POST /v1/events`, `GET/DELETE /v1/events/{event_id}` | ro / rw | maintenance / change history |
| `GET/POST /v1/exceptions`, `GET/PUT/DELETE /v1/exceptions/{exc_id}` | ro / rw | lock exceptions: create, update and revoke need a non-blank `authorization`, each journaled (`exception-add` / `-update` / `-remove`, B9-D1); lanes are recomputed |
| `GET /v1/settings`, `GET/PUT /v1/settings/{key}` | ro / rw | settings; `lock.*` read-only; `migration.switched` only false -> true here |
| `GET /v1/artifact-texts`, `GET/PUT /v1/artifact-texts/{slot_id}` | ro / rw | the fixed text slots of the generated files |
| `POST /v1/import/initial[?replace=true]` | rw | one-time import (below) |
| `POST /v1/import/diff` | rw | drift between a snapshot and the database (read-only) |
| `POST /v1/migration/unswitch` | rw | `{authorization}`: `migration.switched` true -> false (below) |
| `GET /v1/lock` | ro | lock state of every host |
| `POST /v1/hosts/{name}/lock/unlock` | rw | `{task, authorization, by}` (one line each, non-blank) |
| `POST /v1/hosts/{name}/lock/relock` | rw | `{by, reason, ts?}` |
| `POST /v1/lock/relock-all` | rw | relock every UNLOCKED host |
| `POST /v1/lock/audit` | rw | append local audit lines, idempotent by natural key (unknown host -> host_id NULL) |
| `POST /v1/lock/audit/known` | rw | `{natural_keys[]}` -> the subset the database has (reconcile) |
| `GET /v1/llm-registry` | ro | `{document, revisions}` - the LLM registry in tagged form |
| `GET /v1/llm/{record_name}`, `PUT /v1/llm/{record_name}` | ro / rw | one record; PUT needs `If-Match` (409 on mismatch) |
| `POST /v1/llm` | rw | `{record_name, host, record}` -> 201 + ETag 1; 409 exists, 404 `host-missing` |

`GET /v1/hosts` and `GET /v1/hosts/{name}` build the whole export per request (one REPEATABLE READ snapshot);
fine at homelab size, a host filter is the next step when the inventory grows (B7-N3).

## Lock

Each lock change writes `host_lock` and one `lock_audit` row with a new `seq` in one transaction and answers
`{host, state, lock_seq, changed, line, natural_key}`. A relock's `ts` (from the offline queue) must be a UTC
second (else 422); a ts before the unlock it ends, more than 120 s in the future, or an unreadable stored unlock
time gives the route's now. Lock state is never writable through host writes or settings. Rules: [lock model](lock-model.md).

## Rename (A3, c2-e1)

`POST /v1/hosts/{name}/rename {new_name, aliases?: {old: new}, secret_refs?: "keep" | "rename"}`. Refused, nothing
written: unknown host 404; host UNLOCKED 409 `relock-first`; invalid name/alias or an alias key that is not this
host's 422; name or alias taken 409 `name-taken`; reserved words 409 `reserved-name` (B12-D1); an access ref
containing the old UPPER_SNAKE token without `secret_refs` 409 `secret-refs-decision` (lists the refs). In ONE
transaction: the name changes (id stable), aliases are renamed (an alias equal to the new name is dropped);
tokens are rewritten in the host's lane key values, `artifact_entry.names` of all hosts, `HostKeyAlias` /
`HostName`, `llm_server.record_name`, `service.endpoint_url` (and with `secret_refs: rename` the secret refs);
lanes are recomputed (a different lane set -> rollback, 500 `lane-drift`); an event `rename {old, new, aliases}`.
History (lock audit, events) keeps the old name. The answer lists `followups`: free-text mentions and doc links
(never rewritten), known_hosts label, secret-store key (run `rename-secret-key.py` FIRST), Hermes provider keys.
Aliases can be renamed only: adding or dropping an alias has no API path (B7-N2). A host created later with the
old name inherits nothing (everything links by id).

## Delete (A3, D11, B8-D1, B10-D1, B12-D1)

`DELETE /v1/hosts/{name}`: with mentions in other records -> 409 with the list (CLI exit 3). `?force=true`, in
ONE transaction through host-scoped SECURITY DEFINER functions: the host's rows are deleted (CASCADE); each
exception lane that names it loses only that lane's keys (an exception without lanes and references is
deleted, journaled `exception-update` / `exception-remove`); its names are removed from other hosts'
`artifact_entry.names`; `service.endpoint_url` naming it becomes NULL; free text that names it is SCRUBBED to the
neutral token `removed-host` - the names are derived server-side from the host's own rename events and journal
rows, never from the request, and only rows written while that name was the host's (at or after its creation or
the rename that gave it) are rewritten. An older mention of the same word stays and the delete answers 409
`unscrubbable-mentions` (fail closed). Host-less journal rows are purged only by equality (name or
name.FQDN) and only when pushed after that time; `backup_run.file_name` is never rewritten. Reserved words
(action keywords, event kinds, `migration`) are refused at create, rename and delete (409 `reserved-name`). The
answer carries counts only (no name). Afterwards `GET /v1/mentions` for every former and current name is empty.
Procedure: [decommission](decommission.md).

## Import (A1)

`POST /v1/import/initial` accepts a full snapshot only while `host`, `host_lock` and `lock_audit` are empty (else
409); initial lock states are imported verbatim as `import` audit rows; a host with `lock = null` is imported
LOCKED and listed in `locked_by_default`; a non-null `lock_seq` is refused (journal positions are not
importable). `?replace=true` deletes all inventory rows first (same transaction): group doc links go (the
snapshot carries host links only), host-less events stay, seeded entity types stay, and the
`import-reset` event records it; refused once `migration.switched` is true (B7-N5). There is no merge or prune
mode: after G12 the database is the master.

## Migration switch (c3-a1)

`migration.switched` goes false -> true through `PUT /v1/settings/migration.switched` (G14 step 8 only) and true
-> false ONLY through `POST /v1/migration/unswitch {authorization}`: a non-blank text (blank -> 422), executed by
the SECURITY DEFINER function `msm_unswitch` with an event row (kind `migration`, action `unswitch`, no host,
detail = the verbatim authorization); already false -> 200 no-op (B7-N1).

## LLM record contract (A1, c2-a1)

The wire form tags every leaf YAML would load as a non-JSON type: `{"$yaml": "date", "v": "YYYY-MM-DD"}`,
`{"$yaml": "timestamp", "v": <isoformat>}`, `{"$yaml": "float", "v": "inf" | "-inf" | "nan"}`; any other non-JSON
type or a data key `$yaml` is refused. `msm_inventory/llm_record.py` is the only split/rebuild (columns, layout,
checklist, history events). Clearing `workload_lock` or changing `authorized_workload` needs a non-blank
`authorization` (event row with the verbatim text), except taking the lock while no workload is set (B16:g5).
The server-registry wrapper reads `GET /v1/llm-registry`, runs the owner's core on a private tmp YAML and writes
changed records back with `PUT` + `If-Match` / new ones with `POST /v1/llm`.
