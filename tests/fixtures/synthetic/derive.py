"""Derive expected_snapshot.json from dataset.json (T58A, plan 1.15).

    python tests/fixtures/synthetic/derive.py          # rewrites expected_snapshot.json next to this file

The expected snapshot is what the ONE-TIME initial import of the synthetic source files must produce:
msm-snapshot/2, normalized (snapshot.normalize), LLM records split by llm_record.split (typed llm_server
columns + hardware/os_info of the LLM host + llm-history events), every imported value sourced
{kind: "import", ref: "import:<artifact>", at: dataset.import_at}, lock_audit rows with
natural_key = sha256(canonical JSON of the line) + ":" + n (n-th identical line) and source "import".
Facts that only population adds later (MACs from notes, survey hardware/os/storage, prose CPU lines, the
entity type - no source format carries one, so the import holds the builder default `server`) are NOT part of
the import snapshot; tests of those steps read them from dataset.json. Neither is the entity-type catalogue
(migration seed / owner) nor a service whose source is not `import:` (notes-sourced services come with
population).
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent.parent.parent / "src"))

from msm_inventory import llm_record, snapshot  # noqa: E402

HOST_TEXT = ("device_hostname", "purpose_restriction", "status", "notes_link")
IMPORT_ENTITY_TYPE = "server"  # builder default; the real type comes with Phase-2 population (A2)


def _src(dataset: dict, ref: str) -> dict:
    return {"kind": ref.split(":", 1)[0], "ref": ref, "at": dataset["import_at"]}


def natural_key(line: dict, seen: dict) -> str:
    canon = json.dumps(line, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    seen[canon] = seen.get(canon, 0) + 1
    return hashlib.sha256(canon.encode("utf-8")).hexdigest() + f":{seen[canon]}"


def _llm(dataset: dict, host: dict, out: dict) -> None:
    llm = host["llm"]
    parts = llm_record.split(llm["record"])
    out["llm"] = {
        "record_name": llm["record_name"],
        "sort_order": llm["sort_order"],
        "revision": 1,
        **parts["columns"]["llm_server"],
        "checklist": parts["checklist"],
        "layout": parts["layout"],
    }
    src = "import:llm_registry"
    for table, key in (("hardware", "hardware"), ("os_info", "os")):
        cols = parts["columns"][table]
        if cols:
            out[key] = {**cols, "attributes": {}, "sources": {c: _src(dataset, src) for c in cols}}
    out["events"] = [{**e, "source": src} for e in parts["events"]]


def _host(dataset: dict, h: dict) -> dict:
    out = {
        "name": h["name"],
        "entity_type": IMPORT_ENTITY_TYPE,
        "group": h["group"],
        "role": h["role"],
        "is_container_host": h["is_container_host"],
        **dict.fromkeys(HOST_TEXT),
        "aliases": list(h["aliases"]),
        "interfaces": [
            {
                "ifname": None,
                "ip": h["ip"],
                "mac": None,
                "kind": None,
                "is_primary": True,
                "ord": 0,
                "attributes": {},
                "sources": {"ip": _src(dataset, "import:lock_registry")},
            }
        ],
        "access": [dict(a) for a in h["access"]],
        "ssh_options": [list(o) for o in h["ssh_options"]],
        "artifacts": {k: dict(v) for k, v in h["artifacts"].items()},
        "lock": {**h["lock"], "lock_seq": None},
        "hardware": None,
        "os": None,
        "storage": [],
        "llm": None,
        "vault_row": dict(h["vault_row"]),
        "doc_links": [dict(d) for d in h["doc_links"]],
        "events": [],
        "attributes": {},
        "sources": {},
    }
    if h["role"] is not None:
        out["sources"]["role"] = _src(dataset, "import:server_groups")
    if h["is_container_host"]:
        out["sources"]["is_container_host"] = _src(dataset, "import:ssh_config")
    if h["llm"] is not None:
        _llm(dataset, h, out)
    return out


def derive(dataset: dict) -> dict:
    seen: dict = {}
    doc = {
        "format": snapshot.FORMAT,
        "settings": dict(dataset["settings"]),
        "artifact_texts": [
            {"artifact": key.split(".", 1)[0], "slot": key.split(".", 1)[1], "body": "\n".join(lines)}
            for key, lines in dataset["texts"].items()
        ],
        "entity_types": [],  # no source format carries the catalogue (dataset.entity_types: population tests)
        "groups": [{**g, "attributes": {}} for g in dataset["groups"]],
        "hosts": [_host(dataset, h) for h in dataset["hosts"]],
        "services": [
            {
                **{k: v for k, v in s.items() if k != "source"},
                "attributes": {},
                "sources": {
                    k: _src(dataset, s["source"])
                    for k, v in s.items()
                    if v is not None and k not in ("name", "kind", "host", "source")
                },
            }
            for s in dataset["services"]
            if s["source"].startswith("import:")
        ],
        "lock_exceptions": [
            {
                "id": e["id"],
                "fields": dict(e["fields"]),
                "field_order": list(e["fields"]),
                "lanes": [dict(lane) for lane in e["lanes"]],
                "sort_order": e["sort_order"],
            }
            for e in dataset["exceptions"]
        ],
        "lock_audit": [
            {
                "seq": i + 1,
                "line": dict(line),
                "key_order": list(line),
                "source": "import",
                "natural_key": natural_key(line, seen),
            }
            for i, line in enumerate(dataset["audit"])
        ],
    }
    return snapshot.normalize(doc)


def render(doc: dict) -> str:
    return json.dumps(doc, indent=1, ensure_ascii=False) + "\n"


def main() -> int:
    dataset = json.loads((HERE / "dataset.json").read_text(encoding="utf-8"))
    doc = derive(dataset)
    problems = snapshot.validate(doc)
    if problems:
        for p in problems:
            print(f"{p.path}: {p.kind}: {p.reason}", file=sys.stderr)
        return 1
    (HERE / "expected_snapshot.json").write_text(render(doc), encoding="utf-8")
    return 0


if __name__ == "__main__":
    sys.exit(main())
