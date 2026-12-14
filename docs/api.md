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
`exists`, `concurrent-edit`); 413 body too large; 500 `lane-drift` (rename rolled back). The generated-file text
routes (unreleased 0.2.2) answer 422 `invalid-vault-row` / `invalid-artifact-entry` / `unknown-artifact` / `lock-fields` and
404 `artifact-entry-not-found`.

## Endpoints

| Method + path | Token | What |
|---|---|---|
| `GET /v1/export` | ro | the whole inventory (`msm-snapshot/2`) |
| `GET /v1/gaps` | ro | gap report per host (missing required facts, values without a source, open conflicts) |
| `GET /v1/hosts[?group=&entity_type=]`, `GET /v1/hosts/{name}` | ro | hosts (by name or alias) |
| `POST /v1/hosts` | rw | create: LOCKED + an `add` audit row; artifact entries `lock_registry` + `server_groups` always, `ssh_config` with an SSH access, `ssh_sudo` with a `sudo_secret_ref`; sort_order = group max + 10 |
| `PUT` / `PATCH /v1/hosts/{name}` | rw | change fields; any `lock` key -> 422; an alias change -> 422 `use-rename`; a group change renumbers sort_order; access changes add/remove artifact entries (B7-D1) |
| `PUT /v1/hosts/{name}/facts` | rw | hardware / os (merged), storage / disks (each a full-list replace; 0.2.0: `disks` = `[{name, model, size_bytes > 0, kind: ssd\|hdd\|nvme\|sd\|emmc\|usb\|unknown, transport, rotational: bool, sources?}]`, at least one value per disk, a device name at most once) / interfaces in ONE transaction (survey ingest, notes fill); anything else 422 `invalid-facts` |
| `PATCH /v1/hosts/{name}/vault-row` | rw | unreleased 0.2.2: `{cells: {<column>: text \| null}, source}` - vault_row cells of the generated `Server-Groups.md` row ([below](#generated-file-text-of-a-host-issue-14)) |
| `PUT /v1/hosts/{name}/artifacts/{artifact}` | rw | unreleased 0.2.2: `{comment_before: [line...], source}` - the comment lines above the host in the generated SSH config / ssh-sudo ([below](#generated-file-text-of-a-host-issue-14)) |
| `POST /v1/hosts/{name}/rename` | rw | rename (below) |
| `DELETE /v1/hosts/{name}[?force=true]` | rw | delete (below) |
| `GET /v1/mentions?term=` | rw | every record naming a term: `[{table, row, field, kind: structured / free_text / history}]` |
| `GET/POST /v1/groups`, `GET/PUT/DELETE /v1/groups/{name}` | ro / rw | host groups (the vault heading / intro / columns written here are plain text and exact http(s) / mailto links, [SEC-4](#generated-file-text-of-a-host-issue-14)) |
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

## Generated-file text of a host (issue #14)

Two per-host values end up only in GENERATED files and are not derived from host fields: the `vault_row` cells of
the host's row in `Server-Groups.md` (e.g. the Role cell) and `artifacts.<artifact>.comment_before` (the comment
lines above the host in the SSH config and in ssh-sudo). `PUT`/`PATCH /v1/hosts/{name}` still refuse both keys
(422); they have their own routes (unreleased 0.2.2, no migration - the columns exist since `0001`):

- `PATCH /v1/hosts/{name}/vault-row` `{"cells": {"<column>": "text" | null}, "source": ...}` merges the cells
  (1-64 per request; the row is created when the host has none; `null` removes a cell). Setting a value needs a
  `server_groups` artifact entry - the generator renders only those rows - else 422 `invalid-vault-row` (path
  `$`); a request of `null`s only removes (stale) cells of a host without one. A column must be one of
  the host group's vault columns (the default `Host, IP, User, Access, Role/Status` when the group names none),
  except the derived `Host`, `RAM` and `Disk`; `IP` / `User` hold the note after the derived value (P2-D5). A
  stored cell outside the columns can only be removed. A value is single-line markdown cell text (at most 2000
  characters, no `<!--` / `-->`), not blank, without leading or trailing whitespace (the parser strips cells, so
  it would not round-trip), never secret-shaped. Plain text and exact links only (SEC-3; since I14 cycle 6 an
  allow-list, not deny rules). Each line is a sequence of:
  - plain text: any text without `[`, `]`, `` ` ``, `<`, `{`, a character reference (`&name;`, `&#n;`,
    `&#xh;`; a numeric one also without the `;` - `&#106`, `&#x6a` - since python-markdown completes it), a
    control character or a Unicode format character (categories Cc, Cf, Cs, Zl, Zp: zero-width characters, bidi
    controls, `U+FEFF`, soft hyphen). `>` (`RAM > 16 GB`), a bare `&` (`R&D`, `A & B`), a name after `&`
    without the `;` (`&colon`), `:`, `(`, `)`, `*`, `_`, `|`, `#`, `!` and Unicode spaces such as `U+00A0` stay;
  - a link written exactly as `[text](https://...)`, `[text](http://...)` or `[text](mailto:...)`: the text is
    1-200 characters without `[`, `]`, `` ` ``, `<`, `{` and `\`; the target starts with the scheme (any ASCII
    letter case: `HTTPS://` and `MAILTO:` stay; a non-ASCII letter such as `U+017F` for `s` or `U+0131` /
    `U+0130` for `i` is not a scheme letter, and the URL after the scheme may hold any letter) right after the
    `(` and has 1-500 characters after `http(s)://` (1-300 after `mailto:`) without white space, `(`, `)`, `<`,
    `>`, `` ` ``, `[`, `]`, `\`, `{`, `}`, `|`, `"`, `'` (a bare `&` stays: `https://example.org/x?a=1&b=2`); no
    `!` right before the `[` (an image).

  Everything else is 422 - for example another scheme (`javascript:`, `obsidian:`, `data:`, `tel:`), a relative
  or protocol-relative target (`Server-Groups.md#media`, `#media`, `./x`, `//host/x`), a space or other white
  space before the target, a title (`[x](https://example.org "t")`), a reference link or definition (`[docs][a]`,
  `[a]: ...`, also behind a list marker of any length or a definition-list `:`), a wiki link (`[[Note]]`), a
  code span, an attribute list (`{: ...}`, `{href=...}`), raw HTML or an autolink (`<...>`), an image and
  `R&amp;D` or `a &#58 b`. The rule does not judge bare text a viewer may auto-link: `obsidian://...`,
  `www.example.org`, `//host/x` or `ftp://...` without `[..](..)` is plain text and stays, and a viewer that
  auto-links bare text may show it as a link. The 422 reason is fixed text that starts with `plain text and links
  written exactly as [text](https://...), [text](http://...) or [text](mailto:...)` and names the broken part
  (`'[' and ']' only in such a link ...`, ``no '`', '<' or '{' anywhere``, `no character reference (&name; &#n;
  &#xh;, &#n / &#xh also without ';')`, `no image ('!' right before a link)`, `no control or format character`);
  the value is never echoed. The grammar is checked in one linear pass with an input cap of 65536 characters. A
  cell sent with the value it already has is a no-op and is not judged, so cells imported under the import rule
  (they may hold a code span) can be sent back unchanged; other cells of the row are not judged either. Cells
  written by the owner and imported keep the import rule. The same rule (SEC-4) applies to a group's
  `vault.heading`, each `vault.intro` line and each of `vault.columns` written through `POST /v1/groups` and
  `PUT /v1/groups/{name}` (422 `invalid-group`, the issue path names the line). `PUT` judges only what it
  changes: a heading, intro line or column equal to the stored one at the same position is taken unchanged, so
  sending a live group back never fails. The intro lines render as one Markdown paragraph, so a changed intro is
  also judged joined with line breaks (issue path `$.vault.intro`): it passes only when every line is in the
  allowed form - a stored intro line outside it can only be kept in an unchanged intro. `POST` judges everything.
  `POST /v1/import/initial` keeps the import rule.
- `PUT /v1/hosts/{name}/artifacts/{artifact}` `{"comment_before": ["# ...", ...], "source": ...}` replaces the
  comment lines of the host's EXISTING entry (`ssh_config`, `ssh_sudo`, `lock_registry`, `server_groups`;
  another name -> 422 `unknown-artifact`, no entry -> 404 `artifact-entry-not-found` - entries follow the access
  rule of the host routes). At most 50 lines, each starting with `#`, single line, at most 2000 characters, never
  secret-shaped. `ssh_config`: the first line names one of the entry's Host patterns (`# <name-or-alias> ...` -
  the parser's split rule: the name is followed by the end or a non-word character; any other first line would
  make `inventory generate` refuse the file; a rename rewrites that leading pattern when it is itself a renamed
  name or alias - the lead is matched over the entry's old Host patterns only, longest first, the same set the
  parser and this route use - so `# mr-eta-device ...` stays when only the alias `mr-eta` is renamed while
  `mr-eta-device` is a pattern, `# nas.lan ...` stays when only `nas` is renamed while `nas.lan` is a pattern,
  and a host name or alias that is no Host pattern never decides: a line that starts the host's comment before
  a rename starts it after).
  `ssh_sudo`: every line is `#` alone or `# text` without trailing whitespace (`#x`, `##`, `# a ` are refused -
  the ssh-sudo parser stores the line stripped, so they would not round-trip). `server_groups` (a `#` line is a
  Markdown heading) and `lock_registry` (renders no host comment) take only `[]`. `[]` clears.
- `source` is required: a source object `{kind, ref, at}` or a `PREFIX:REF` string (`owner:<date>`,
  `vault:<file>#<anchor>`, `survey:<host>@<UTC>`, ...; `at` = now), checked like `--source` of the CLI.
- Journal: each changed path writes one event (kind `host:text`, action `vault_row:cell` or
  `artifact:comment_before`, `detail {path, old, new, source, by: <api request ref>, at}`, `source` = the ref);
  an unchanged value writes nothing. `host:text` is reserved: `POST /v1/events` refuses it (422 `reserved-kind`),
  `DELETE /v1/events/{id}` keeps it (409). The words contain `:`, so they can never be a host name.
  Event kinds a client may `POST /v1/events` (SEC-2): an allow-list - ASCII lower-case letters, digits, `-` and
  `_`, first a letter or digit, at most 64 characters (`[a-z0-9][a-z0-9_-]{0,63}`); anything else (upper case,
  `:`, spaces, non-ASCII letters, invisible characters, colon / hyphen look-alikes) is 422 `invalid-kind`, the
  kind not echoed. The reserved kinds (`migration`, `llm-history`, `llm-authorization`, `rename`, `host:text`)
  are 422 `reserved-kind`. Kinds already stored outside the allow-list (an import, older data such as
  `Wartung`) stay readable through `GET /v1/events?kind=...`; only the POST applies the rule. A reader (a
  tool, a report, `GET /v1/events?kind=...`) compares the kind EXACTLY, byte for byte: the allow-list still lets
  a client post a kind that differs from a reserved one by a visible ASCII character (`host-text`,
  `host_text`, `llm_history`, `renames`), and such an event is not a journal, history or rename event - only the
  exact reserved strings are, and only the server writes them.
- Shape limits first (PERF-3): a body nested deeper than 3 levels, with more than 256 keys and list items, a key
  or string longer than 8000 characters, or more than 256 KiB of text is 422 (`invalid-vault-row` /
  `invalid-artifact-entry`, path `$`, a fixed reason, nothing echoed) before the secret scan and the lock-field
  check run. The host routes (`POST/PUT/PATCH /v1/hosts...`) do the same with limits far above a host body
  (16 levels, 10000 items, keys 1024 / strings 65536 characters, 2 MiB of text; 422 `invalid-host`);
  `PUT .../facts` applies these limits to its whole body (every part: `hardware`, `os`, `storage`, `disks`,
  `interfaces`) before any part is checked or the database is read (422 `invalid-facts`, path `$`).
- Every write of these routes answers with the host as `GET /v1/hosts/{name}`, built from that host's rows only
  (PERF-1: `snapshot_io.export_host`, byte-identical to the host of `GET /v1/export`); `GET /v1/hosts/{name}`,
  `POST/PUT/PATCH /v1/hosts...` and `PUT .../facts` do the same, so a host write no longer exports the whole
  database inside the transaction that holds the host's row locks.
- The journal is bounded (PERF-2): the server keeps the newest 20 `host:text` events per host and path; the
  write that adds the 21st for a path deletes the oldest one of that path in the same transaction. Only
  `host:text` events of that host and path are pruned (other paths, hosts and kinds stay); clients still cannot
  delete `host:text` events (`DELETE /v1/events/{id}` 409). An import with more than 20 events for a path keeps
  them until the next write of that path.
- Like the other host writes there is no revision / `If-Match`: the host row is locked for the transaction and
  the last write wins. Refusals write nothing; the answer is the host as `GET /v1/hosts/{name}`.
- Afterwards `inventory generate` (or the next `inventory lock sync`) renders the new text; the events and the
  changed cells/comments show as drift in a pre-switch `inventory diff`, like every database-side change.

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
