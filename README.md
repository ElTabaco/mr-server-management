# mr-server-management

Inventory of the homelab servers: a PostgreSQL 18 database on k3s (Argo CD), a REST API (`msm_api`) and a
Hermes `inventory` CLI (`msm_inventory`). The database is the single source of truth; local SSH config,
ssh-sudo host table, server-lock registry, LLM `servers.yaml` and the vault group tables are generated from it.
Grafana shows read-only dashboards.

> Status: under construction (Phase 1). This README is a stub; the full reference of every value (ports,
> env vars, volumes, paths, UID/GID, schedules, retention, Secret names, required external values) follows.

This repository is public: it contains code, chart, schema and docs only, never server data. Real values
live in an external values file and are applied with `kubernetes/apply.sh`. Examples use placeholders
(`192.168.x.x`, `<node-a-ip>`, `nasName.local`, `192.0.2.0/24`).

## Development

```bash
python3 -m venv .venv                                  # or any venv outside the repo
.venv/bin/pip install --require-hashes -r requirements/dev.lock
scripts/dev-postgres.sh install                        # pinned PostgreSQL 18 .debs, no root/docker/apt
eval "$(scripts/dev-postgres.sh env)"                  # exports PG_BIN only
.venv/bin/python -m pytest -q                          # src/ via pyproject, no PYTHONPATH
.venv/bin/ruff check . && .venv/bin/ruff format --check .
```

Requirements: `requirements/api.txt` (service), `requirements/cli-yaml.txt` (optional PyYAML for the LLM
registry), `requirements/dev.txt` (tests + lint). Each has a hashed lock (`*.lock`, all transitive
dependencies, `pip install --require-hashes`), generated with
`pip-compile --generate-hashes --allow-unsafe --strip-extras --no-header --annotation-style=line -o X.lock X.txt`
under Python 3.14; regenerate the lock whenever a `.txt` pin changes (a test compares both).
Design decisions: [docs/decisions.md](docs/decisions.md).

### Environment variables (development and tests)

| Variable | Default | Meaning |
|---|---|---|
| `MSM_PG_ROOT` | `${XDG_CACHE_HOME:-$HOME/.cache}/msm/pg18` | extraction root of `scripts/dev-postgres.sh` (outside the repo) |
| `PG_BIN` | unset | PostgreSQL bin dir; the tests start a throwaway cluster from it (`dev-postgres.sh env` prints it) |
| `MSM_TEST_DSN` | unset | use this server instead (CI); a password in it is moved into a 0600 passfile, never printed |
| `MSM_ALLOW_NO_PG` | unset | `1` skips the PostgreSQL tests explicitly; without PG and without it the session fails |

Never export `MSM_FORBID_LIVE`, `PYTHONPATH`, `LD_LIBRARY_PATH`, `PYTHONHOME` or `PYTHONSTARTUP` in a shell:
the test runner sets the guard env per child process only.

### API environment (`python -m msm_api.main`, port 8080)

| Variable | Default | Meaning |
|---|---|---|
| `MSM_DB_HOST` | required | PostgreSQL host |
| `MSM_DB_PORT` | `5432` | PostgreSQL port |
| `MSM_DB_NAME` | `msm` | database name |
| `MSM_DB_APP_USER` | `msm_app` | least-privilege application role |
| `MSM_DB_APP_PASSWORD` | unset | its password (from a Secret) |
| `MSM_API_RW_TOKEN` | required | bearer token for every method (>= 32 characters) |
| `MSM_API_RO_TOKEN` | required | bearer token for GET/HEAD only (>= 32 characters, differs from the rw token) |
| `MSM_LOG_LEVEL` | `info` | `debug`, `info`, `warning`, `error`, `critical` |
| `MSM_API_MAX_BODY_BYTES` | `8388608` (8 MiB) | larger request bodies get 413; checked before the body is read, after the token |

`/v1/*` checks the token from the headers before any body byte is read (401/403), then the size cap (413).
`/metrics` caches its database queries for 10 s. `/docs` (Swagger UI) loads its JS/CSS from a CDN (FastAPI
default), so the browser that opens it needs internet access; `/openapi.json` has no such dependency.

### Local leak guard (owner machines only)

`scripts/leak-guard.py` keeps real names out of this public repo. `build` creates a local denylist (0600, in a
0700 directory outside any work tree) plus a `.seal` (term count + sha256); `scan` fails closed on a missing,
empty or changed-since-seal denylist. `install-hooks --repo . --denylist FILE` installs pre-commit, commit-msg
and pre-push hooks that run a pinned copy of the guard stored next to the denylist; it refuses when
`core.hooksPath` is set and refuses to replace a foreign hook without `--force` (a `<hook>.pre-leak-guard`
backup is kept). Re-run `install-hooks` after changing the guard. Not covered: `--no-verify`, git notes, web
edits; CI runs `scripts/check-no-real-values.sh` (generic patterns only).
