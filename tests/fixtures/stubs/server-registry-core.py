#!/usr/bin/python3
"""SYNTHETIC minimal server-registry core for CI (plan 1.16, c2-a4) - written from the documented interface of
plan 0 fact 5 (servers.yaml = comment header + yaml.safe_dump(sort_keys=False, default_flow_style=False,
width=100), path from $SERVER_REGISTRY), never copied from the owner's tool. Needs PyYAML.

No default path: SERVER_REGISTRY is required (missing -> exit 2). Every call writes `server-registry-core
argv=<json of argv[1:]>` to stderr.

    list | show NAME | check-lock NAME                                       read
    init NAME [--host H] | set NAME KEY VALUE | append NAME KEY VALUE         write (KEY dotted, VALUE YAML)
    set-state NAME STATE | lock NAME WORKLOAD | unlock NAME --authorization TEXT
    authorize-workload NAME WORKLOAD --authorization TEXT | checklist NAME [--mark ITEM] | verify NAME
"""

import datetime as dt
import json
import os
import sys

import yaml

DUMP_ARGS = {"sort_keys": False, "default_flow_style": False, "width": 100}
WRITES = ("init", "set", "append", "set-state", "lock", "unlock", "authorize-workload", "verify")


def load(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    lines, header = text.split("\n"), []
    while lines and (lines[0].startswith("#") or (header and lines[0] == "")):
        header.append(lines.pop(0))
    doc = yaml.safe_load("\n".join(lines)) or {}
    return header, doc


def save(path, header, doc):
    body = yaml.safe_dump(doc, **DUMP_ARGS)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(header) + "\n" + body if header else body)


def _dotted(record, key, create=True):
    parts = key.split(".")
    for p in parts[:-1]:
        if create and not isinstance(record.get(p), dict):
            record[p] = {}
        record = record[p]
    return record, parts[-1]


def _opt(argv, flag):
    return argv[argv.index(flag) + 1] if flag in argv[:-1] else None


def _marked(o):
    if isinstance(o, dt.date):
        return f"<{type(o).__name__} {o.isoformat()}>"
    return repr(o)


def main(argv):  # noqa: C901, PLR0911, PLR0912 - one flat dispatcher, the stub's whole interface
    print("server-registry-core argv=" + json.dumps(argv[1:]), file=sys.stderr)
    path = os.environ.get("SERVER_REGISTRY")
    if not path:
        print("server-registry-core: SERVER_REGISTRY is required (no default)", file=sys.stderr)
        return 2
    cmd, args = (argv[1] if len(argv) > 1 else None), argv[2:]
    header, doc = load(path)
    servers = doc.setdefault("servers", {})
    if cmd == "list":
        for name in servers:
            print(name)
        return 0
    if not args:
        print("usage: server-registry-core COMMAND NAME ...", file=sys.stderr)
        return 2
    name = args[0]
    if cmd == "init":
        if name in servers:
            print(f"exists: {name}", file=sys.stderr)
            return 1
        host = _opt(args, "--host") or name
        servers[name] = {"server": {"host": host}, "state": "idle", "llm_active": False}
    elif name not in servers:
        print(f"unknown record: {name}", file=sys.stderr)
        return 1
    record = servers.get(name)
    if cmd == "show":
        print(json.dumps(record, default=_marked, sort_keys=True))
        return 0
    if cmd == "check-lock":
        print((record.get("lock") or {}).get("workload_lock"))
        return 0
    if cmd == "checklist" and "--mark" not in args:
        print(json.dumps(record.get("checklist") or {}, sort_keys=True))
        return 0
    if cmd in ("set", "append") and len(args) == 3:
        parent, leaf = _dotted(record, args[1])
        value = yaml.safe_load(args[2])
        if cmd == "set":
            parent[leaf] = value
        else:
            parent.setdefault(leaf, []).append(value)
    elif cmd == "set-state" and len(args) == 2:
        record["state"] = args[1]
    elif cmd == "lock" and len(args) == 2:
        record.setdefault("lock", {})["workload_lock"] = args[1]
    elif cmd in ("unlock", "authorize-workload"):
        auth = _opt(args, "--authorization")
        if not auth or not auth.strip():
            print(f"{cmd} needs --authorization", file=sys.stderr)
            return 2
        lock = record.setdefault("lock", {})
        if cmd == "unlock":
            lock["workload_lock"] = None
        else:
            lock["authorized_workload"] = args[1]
    elif cmd == "checklist":
        record.setdefault("checklist", {})[_opt(args, "--mark")] = True
    elif cmd == "verify":
        record["last_verified"] = dt.date(2026, 2, 1)
    elif cmd != "init":
        print(f"usage: unknown or incomplete command {cmd!r}", file=sys.stderr)
        return 2
    save(path, header, doc)
    print(f"{cmd} {name}: ok")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
