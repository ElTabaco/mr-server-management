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
python3 -m venv /opt/data/cache/tools/msm-venv
/opt/data/cache/tools/msm-venv/bin/pip install -r requirements/dev.txt
/opt/data/cache/tools/msm-venv/bin/python -m pytest -q      # src/ via pyproject, no PYTHONPATH
/opt/data/cache/tools/msm-venv/bin/ruff check . && /opt/data/cache/tools/msm-venv/bin/ruff format --check .
```

Requirements: `requirements/api.txt` (service), `requirements/cli-yaml.txt` (optional PyYAML for the LLM
registry), `requirements/dev.txt` (tests + lint). Design decisions: [docs/decisions.md](docs/decisions.md).
