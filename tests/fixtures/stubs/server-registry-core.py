#!/usr/bin/python3
"""SYNTHETIC minimal server-registry core for CI (plan 1.16, c2-a4; B14:g2). Written from the documented
interface of the owner's tool (plan 0 fact 5: servers.yaml = comment header + yaml.safe_dump(sort_keys=False,
default_flow_style=False, width=100), path from $SERVER_REGISTRY) and its argv / record layout, never copied
from it. Needs PyYAML.

No default path: SERVER_REGISTRY is required (missing -> exit 2). Every call writes `server-registry-core
argv=<json of argv[1:]>` to stderr. argparse with the default abbreviations (`--ma` = `--mark`, `--auth` =
`--authorization`, `--opt=value`), as in the owner's tool.

    list | show NAME | check-lock NAME [--workload W]                                             read
    init NAME --host H --ssh-user U --auth-method publickey|password [--credential-ref R] [--key-ref K]
    set NAME PATH VALUE | append NAME PATH VALUE        (PATH dotted, never state.*; VALUE true/false/null/int/
                                                        float/text)
    set-state NAME STATE --reason R | lock NAME --owner O --reason R [--workload W]
    unlock NAME --authorization TEXT | authorize-workload NAME --workload W --authorization TEXT
    verify NAME --alias A --result ok|fail | checklist NAME [--mark [ITEM ...]]                    write

Record layout of `init` (the owner's tool): server / access / hardware / software / llm / optimization /
state {state, llm_active, workload_lock (bool), authorized_workload, lock_owner, lock_reason, lock_created_at}
/ verification / checklist (CHECKLIST, booleans) / history. Exit codes: a refused command exits 1 with one
line (sys.exit(text)); `checklist` exits 1 while an item is open, 0 when every item is done. `show` prints
the record as JSON with dates marked `<date ...>` (test helper; the owner's tool prints YAML).
"""

import argparse
import datetime as dt
import json
import os
import sys

import yaml

DUMP_ARGS = {"sort_keys": False, "default_flow_style": False, "width": 100}
CHECKLIST = (
    "server_identity_recorded",
    "hardware_discovered",
    "software_backend_discovered",
    "optimization_objective_known",
    "model_candidates_evaluated",
    "user_approved_model_selection",
    "model_selected",
    "model_installed",
    "configuration_optimized",
    "benchmark_completed",
    "final_configuration_validated",
    "workload_lock_state_established",
    "server_record_updated",
    "lessons_learned_recorded",
    "subagent_knowledge_improved",
    "final_report_presented",
)
STATES = ("AVAILABLE", "MAINTENANCE", "LLM_ACTIVE", "WORKLOAD_RESERVED", "OFFLINE")
STAMP = "2026-02-01T00:00:00Z"


def load(path):
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    lines, header = text.split("\n"), []
    while lines and (lines[0].startswith("#") or (header and lines[0] == "")):
        header.append(lines.pop(0))
    doc = yaml.safe_load("\n".join(lines)) or {}
    doc.setdefault("servers", {})
    return header, doc


def save(path, header, doc):
    body = yaml.safe_dump(doc, **DUMP_ARGS)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(header) + "\n" + body if header else body)


def _marked(o):
    if isinstance(o, dt.date):
        return f"<{type(o).__name__} {o.isoformat()}>"
    return repr(o)


def _value(raw):
    low = raw.lower()
    if low in ("true", "false"):
        return low == "true"
    if low in ("null", "none", ""):
        return None
    for kind in (int, float):
        try:
            return kind(raw)
        except ValueError:
            pass
    return raw


def _blank(name, host, user, method, cred):
    return {
        "server": {"name": name, "hostname": None, "address": host, "operating_system": None, "kernel": None},
        "access": {"ssh_user": user, "auth_method": method, "credential_ref": cred, "key_ref": None},
        "hardware": {"cpu": None, "ram": None, "gpu": None},
        "software": {"llama_cpp": None, "other_runtimes": None},
        "llm": {"model": None, "quantization": None, "backend": None, "context": None, "endpoint": None},
        "optimization": {"objective": None, "benchmark": None, "selected_reason": None},
        "state": {
            "state": "MAINTENANCE",
            "llm_active": False,
            "workload_lock": False,
            "authorized_workload": None,
            "lock_owner": None,
            "lock_reason": None,
            "lock_created_at": None,
        },
        "verification": {
            "last_verified_at": None,
            "last_verification_result": None,
            "last_verification_alias_served": None,
        },
        "checklist": dict.fromkeys(CHECKLIST, False),
        "history": {
            "integration_date": STAMP,
            "changes": [],
            "failures": [],
            "fixes": [],
            "lessons_learned": [],
        },
    }


def _log(rec, action, detail):
    rec.setdefault("history", {}).setdefault("changes", []).append(
        {"at": STAMP, "action": action, "detail": detail}
    )


def _node(rec, path):
    if path.startswith("state."):
        sys.exit("server-registry-core: use set-state / lock / unlock for the state block")
    node, parts = rec, path.split(".")
    for p in parts[:-1]:
        node = node.setdefault(p, {})
        if not isinstance(node, dict):
            sys.exit(f"server-registry-core: {path} traverses a non-mapping")
    return node, parts[-1]


def _auth(text):
    if len((text or "").strip()) < 4:
        sys.exit("server-registry-core: --authorization with the user's verbatim text is required")
    return text.strip()


def parser():
    p = argparse.ArgumentParser(prog="server-registry")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("list")
    for name in ("show", "check-lock", "init", "set", "append", "set-state", "lock", "unlock"):
        sub.add_parser(name).add_argument("name")
    sub.choices["check-lock"].add_argument("--workload")
    s = sub.choices["init"]
    s.add_argument("--host", required=True)
    s.add_argument("--ssh-user", required=True)
    s.add_argument("--auth-method", required=True)
    s.add_argument("--credential-ref")
    s.add_argument("--key-ref")
    for name in ("set", "append"):
        sub.choices[name].add_argument("path")
        sub.choices[name].add_argument("value")
    sub.choices["set-state"].add_argument("state")
    sub.choices["set-state"].add_argument("--reason", required=True)
    s = sub.choices["lock"]
    s.add_argument("--owner", required=True)
    s.add_argument("--reason", required=True)
    s.add_argument("--workload")
    sub.choices["unlock"].add_argument("--authorization", default="")
    s = sub.add_parser("authorize-workload")
    s.add_argument("name")
    s.add_argument("--workload", required=True)
    s.add_argument("--authorization", default="")
    s = sub.add_parser("verify")
    s.add_argument("name")
    s.add_argument("--alias", required=True)
    s.add_argument("--result", choices=["ok", "fail"], required=True)
    s = sub.add_parser("checklist")
    s.add_argument("name")
    s.add_argument("--mark", nargs="*", default=None)
    return p


def run(a, path):  # noqa: C901, PLR0911, PLR0912 - one flat dispatcher, the stub's whole interface
    header, doc = load(path)
    servers = doc["servers"]
    if a.cmd == "list":
        for name, rec in servers.items():
            st = rec.get("state") or {}
            print(f"{name} {st.get('state')} {'LOCKED' if st.get('workload_lock') else 'free'}")
        return 0
    if a.cmd == "init":
        if a.name in servers:
            sys.exit(f"server-registry-core: {a.name!r} already exists")
        if not a.name.endswith("-server"):
            sys.exit("server-registry-core: the name must end in '-server'")
        if a.auth_method not in ("publickey", "password"):
            sys.exit("server-registry-core: --auth-method must be publickey or password")
        rec = _blank(a.name, a.host, a.ssh_user, a.auth_method, a.credential_ref)
        rec["checklist"]["server_identity_recorded"] = True
        _log(rec, "init", f"record created for {a.host}")
        servers[a.name] = rec
        save(path, header, doc)
        return 0
    rec = servers.get(a.name)
    if rec is None:
        sys.exit(f"server-registry-core: no such server {a.name!r}")
    st = rec.setdefault("state", {})
    if a.cmd == "show":
        print(json.dumps(rec, default=_marked, sort_keys=True))
        return 0
    if a.cmd == "check-lock":
        if not st.get("workload_lock"):
            return 0
        return 0 if a.workload and a.workload == st.get("authorized_workload") else 3
    if a.cmd in ("set", "append"):
        node, leaf = _node(rec, a.path)
        if a.cmd == "set":
            node[leaf] = _value(a.value)
        else:
            cur = node.get(leaf)
            if cur is not None and not isinstance(cur, list):
                sys.exit(f"server-registry-core: {a.path} is not a list")
            node[leaf] = [*(cur or []), a.value]
        _log(rec, a.cmd, a.path)
    elif a.cmd == "set-state":
        if a.state not in STATES:
            sys.exit("server-registry-core: unknown state")
        st["state"], st["llm_active"] = a.state, a.state == "LLM_ACTIVE"
        _log(rec, "set-state", a.reason)
    elif a.cmd == "lock":
        if st.get("workload_lock"):
            return 0
        st.update(workload_lock=True, lock_owner=a.owner, lock_reason=a.reason, lock_created_at=STAMP)
        st["authorized_workload"] = a.workload
        rec.setdefault("checklist", {})["workload_lock_state_established"] = True
        _log(rec, "lock", a.reason)
    elif a.cmd == "unlock":
        _auth(a.authorization)
        if not st.get("workload_lock"):
            return 0
        st.update(workload_lock=False, lock_owner=None, lock_reason=None, lock_created_at=None)
        st["authorized_workload"] = None
        _log(rec, "unlock", "user authorization")
    elif a.cmd == "authorize-workload":
        _auth(a.authorization)
        st.update(authorized_workload=a.workload, state="WORKLOAD_RESERVED")
        _log(rec, "authorize-workload", a.workload)
    elif a.cmd == "verify":
        rec.setdefault("verification", {}).update(
            last_verified_at=dt.date(2026, 2, 1),
            last_verification_result=a.result,
            last_verification_alias_served=a.alias,
        )
        if a.result == "ok":
            rec.setdefault("checklist", {})["final_configuration_validated"] = True
        _log(rec, "verify", a.result)
    elif a.cmd == "checklist":
        cl = rec.setdefault("checklist", dict.fromkeys(CHECKLIST, False))
        if a.mark:
            for item in a.mark:
                if item not in CHECKLIST:
                    sys.exit(f"server-registry-core: unknown checklist item {item!r}")
                cl[item] = True
            _log(rec, "checklist", "marked")
            save(path, header, doc)
        done = sum(1 for k in CHECKLIST if cl.get(k))
        print(f"{done}/{len(CHECKLIST)} complete")
        return 0 if done == len(CHECKLIST) else 1
    save(path, header, doc)
    print(f"{a.cmd} {a.name}: ok")
    return 0


def main(argv):
    print("server-registry-core argv=" + json.dumps(argv[1:]), file=sys.stderr)
    path = os.environ.get("SERVER_REGISTRY")
    if not path:
        print("server-registry-core: SERVER_REGISTRY is required (no default)", file=sys.stderr)
        return 2
    return run(parser().parse_args(argv[1:]), path)


if __name__ == "__main__":
    sys.exit(main(sys.argv))
