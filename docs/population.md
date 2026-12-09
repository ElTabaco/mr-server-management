# Population procedure (plan 1.9, A2, s3; gates G15-G17)

The initial import (G12) carries only what the five source files hold. Every other fact - hardware, OS,
storage, MACs, roles, prose details - is **population**: proposed from notes or surveyed from the host, reviewed
by the owner, then written through the API with a source on every value. Nothing is written without a dry-run.

## 1. What to read

| Input | Command | Source written |
|-------|---------|----------------|
| Vault file (`Projects/Server-Groups.md`): `### <host> (<free text>)` sections, bullets `- **Key:** value`, two-column key/value tables, `[[wikilinks]]` | `inventory extract-notes --vault FILE [--skills DIR] --out proposals.json` | `vault:<dir>/<file>#<host>:L<line>` |
| Skill references (`<skills>/<skill>/references/*.md`, same structure) | `--skills DIR` of `extract-notes` | `skill:<skill>/references/<file>#<host>:L<line>` |
| Free prose of the same files | the agent, by hand, into the same `msm-proposals/1` file (section 2) | `vault:...#<host>:L<line>` |
| Survey of one host (`survey/host-survey.sh`, `survey/adb-survey.sh`, run after the owner's unlock, G16) | `inventory survey-ingest HOST FILE [--dry-run] [--prefer survey]` | `survey:<host>@<UTC>` |

Group tables are import data (G12) and give no proposals. Only the first token of a `###` heading names a host,
and only when the file's tables list that host; other `###` headings are not host sections.

## 2. Proposal format and citation rules

```json
{"format": "msm-proposals/1", "proposals": [
  {"id": "n1", "host": "<name>", "field": "hardware.cpu", "value": "<text>",
   "source": "vault:Projects/Server-Groups.md#<host>:L<line>", "confidence": "high"}
]}
```

- `field`: a host fact (`role`, `status`, `device_hostname`, `purpose_restriction`, `is_container_host`,
  `notes_link`), `hardware.<cpu|gpu|memory_mb|cpu_cores|arch>`, `os.<os_name|kernel|...>`, `interface.mac`
  (primary interface), `doc_link` (a wikilink target) or `attributes.<key>`.
- **Cite file and line** of the exact text the value comes from. Never invent a value, never combine two lines
  into one value, never copy a credential (the ingest rejects secret-shaped values and names only the id).
- `confidence`: `high` = the line states the value literally; `medium` = a link or an obvious abbreviation;
  `low` = an interpretation of prose. Low-confidence proposals go to the owner's review list, never to `--select`
  without a confirmation.

## 3. Review step (owner)

1. `inventory ingest proposals.json --dry-run` prints one line per proposal (`id host field = value (source)`)
   and the rejected ones (`rejected <id>: <reason>`). A rejected proposal blocks the whole file: fix or drop it.
2. The agent shows the owner the summary (counts per host and field, every `low` proposal verbatim).
3. The owner names the ids to write; the agent runs `inventory ingest proposals.json --select <ids>`.
4. `inventory gaps` lists what is still missing (exit 1 while gaps exist).

## 4. Survey ingest and conflicts

- `survey-ingest` compares each survey fact with the stored value: absent -> written with the survey source;
  equal -> nothing; different -> `conflict <path>: stored <value> (<source kind>), survey <value>` and the stored
  value stays. Exit 1 while a conflict is open.
- The owner decides each conflict: keep the stored value (nothing to do), or re-run with `--prefer survey`
  (every conflicting value is overwritten and re-stamped with the survey source), or set the value by hand with
  `inventory set HOST key=value --source owner:<date>`.
- Kinds the survey reports that are not table facts (services, listening ports, containers) are counted, not
  ingested; services are added with `inventory service add` after review.

## 5. Gap report to the owner

After each population round the agent sends the owner: the `inventory gaps` table (missing required facts per
host, values without a source, open conflicts), the open survey conflicts, and the hosts not surveyed yet. The
owner answers with values (`--source owner:<date>`), with a survey unlock (G16) or with "leave it open".

## 6. Rules that always hold

- Survey one host at a time: G16 unlocks it for the survey task, and the relock comes right after it.
- Read-modify-write: `survey-ingest`, `ingest` and `set` read the host, then write; a concurrent writer in
  between is not detected (the API has no host revision). Run population steps one at a time.
- `set HOST attributes.<k>=null` removes the attribute; `service set NAME key=null` clears the value and its
  source (B12-F1).
