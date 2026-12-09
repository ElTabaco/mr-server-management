#!/usr/bin/env python3
"""README completeness check (owner rule: the README documents ALL values; plan AC16; T48).

Collects every value a user can set or must know and reports each one README.md does not contain literally:
  values    every leaf key of kubernetes/chart/values.yaml as a dotted path (api.image.repository, ...)
  env       environment variables read by the code: string literals MSM_* / SERVER_MANAGEMENT_* /
            SERVER_LOCK_DIR / SERVER_REGISTRY in src/, hermes/, cli/; `${NAME:-...}` inputs of the shell
            scripts (scripts/, kubernetes/apply.sh, chart files/, survey/); container env names of the render;
            Dockerfile ENV / ARG names
  port      containerPort / Service port numbers of the render, Dockerfile EXPOSE
  path      volume mountPaths of the render, PGDATA
  secret    Secret name/key pairs the render references (secretKeyRef)
  uid       runAsUser / runAsGroup / fsGroup of the render, Dockerfile USER
  schedule  CronJob schedules of the render
The render is `helm template` of the chart with ci/test-values.yaml (validate.sh passes it with --render).

Usage: check-readme-values.py [--repo DIR] [--readme FILE] [--render RENDER.yaml]
Prints `missing <category> <value>` per gap and `N values, M missing`; exit 0 complete, 1 gaps, 2 setup error.
Needs PyYAML; helm only when --render is not given.
"""

from __future__ import annotations

import argparse
import ast
import os
import re
import subprocess
import sys
from pathlib import Path

import yaml

ENV_LITERAL = re.compile(r"^(MSM_[A-Z0-9_]+|SERVER_MANAGEMENT_[A-Z0-9_]+|SERVER_LOCK_DIR|SERVER_REGISTRY)$")
SHELL_INPUT = re.compile(r"\$\{([A-Z][A-Z0-9_]*):[-=?]")
SHELL_ASSIGN = re.compile(r"^\s*(?:local\s+|export\s+|readonly\s+)?([A-Z][A-Z0-9_]*)=(.*)$", re.M)
SHELL_GLOBS = ("scripts/*.sh", "kubernetes/*.sh", "kubernetes/chart/files/*.sh", "survey/*.sh")
PY_ROOTS = ("src", "hermes", "cli")


def _leaves(node: object, prefix: str = "") -> list[str]:
    if isinstance(node, dict) and node:
        return [
            k for key, value in node.items() for k in _leaves(value, f"{prefix}.{key}" if prefix else key)
        ]
    return [prefix] if prefix else []


def _py_files(repo: Path) -> list[Path]:
    files: list[Path] = []
    for root in PY_ROOTS:
        base = repo / root
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and (
                path.suffix == ".py" or path.read_bytes()[:40].startswith(b"#!/usr/bin/env python")
            ):
                files.append(path)
    return files


def _py_env(repo: Path) -> set[str]:
    names: set[str] = set()
    for path in _py_files(repo):
        try:
            tree = ast.parse(path.read_text(encoding="utf-8"))
        except (SyntaxError, UnicodeDecodeError):
            continue
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Constant)
                and isinstance(node.value, str)
                and ENV_LITERAL.match(node.value)
            ):
                names.add(node.value)
    return names


def _shell_env(repo: Path) -> set[str]:
    """`${NAME:-...}` / `${NAME:=...}` / `${NAME:?...}` names a script reads from its environment: never
    assigned in that script, or only by a self-default (NAME="${NAME:-x}"). A local variable (STATE=$(...))
    is no input."""
    names: set[str] = set()
    for pattern in SHELL_GLOBS:
        for path in sorted(repo.glob(pattern)):
            text = path.read_text(encoding="utf-8")
            local = {
                name
                for name, value in SHELL_ASSIGN.findall(text)
                if not value.lstrip('"').startswith(f"${{{name}:")
            }
            names.update(n for n in SHELL_INPUT.findall(text) if n not in local)
    return names


def _dockerfile(repo: Path, found: dict[str, set[str]]) -> None:
    path = repo / "Dockerfile"
    if not path.is_file():
        return
    for line in path.read_text(encoding="utf-8").splitlines():
        words = line.split()
        if not words:
            continue
        if words[0] in ("ENV", "ARG"):
            for word in words[1:]:
                name = word.split("=", 1)[0]
                if re.fullmatch(r"[A-Z][A-Z0-9_]*", name):
                    found["env"].add(name)
        elif words[0] == "EXPOSE":
            found["port"].update(w.split("/")[0] for w in words[1:])
        elif words[0] == "USER":
            found["uid"].update(words[1].split(":"))


def _pod(doc: dict) -> dict | None:
    spec = doc.get("spec") or {}
    if doc.get("kind") in ("Deployment", "StatefulSet", "DaemonSet", "Job"):
        return (spec.get("template") or {}).get("spec")
    if doc.get("kind") == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    return None


def _render(docs: list[dict], found: dict[str, set[str]]) -> None:
    for doc in docs:
        if doc.get("kind") == "Service":
            for port in (doc.get("spec") or {}).get("ports") or []:
                found["port"].add(str(port.get("port")))
        if doc.get("kind") == "CronJob":
            found["schedule"].add(str(doc["spec"]["schedule"]))
        pod = _pod(doc)
        if not pod:
            continue
        scs = [pod.get("securityContext") or {}]
        for container in (pod.get("initContainers") or []) + (pod.get("containers") or []):
            scs.append(container.get("securityContext") or {})
            for port in container.get("ports") or []:
                found["port"].add(str(port.get("containerPort")))
            for mount in container.get("volumeMounts") or []:
                found["path"].add(mount["mountPath"])
            for env in container.get("env") or []:
                found["env"].add(env["name"])
                if env["name"] == "PGDATA" and env.get("value"):
                    found["path"].add(env["value"])
                ref = (env.get("valueFrom") or {}).get("secretKeyRef")
                if ref:
                    found["secret"].add(f"{ref['name']}/{ref['key']}")
        for sc in scs:
            for key in ("runAsUser", "runAsGroup", "fsGroup"):
                if sc.get(key) is not None:
                    found["uid"].add(str(sc[key]))


def collect(repo: Path, docs: list[dict]) -> dict[str, set[str]]:
    found: dict[str, set[str]] = {
        k: set() for k in ("values", "env", "port", "path", "secret", "uid", "schedule")
    }
    values = yaml.safe_load((repo / "kubernetes" / "chart" / "values.yaml").read_text(encoding="utf-8")) or {}
    found["values"].update(_leaves(values))
    found["env"].update(_py_env(repo) | _shell_env(repo))
    _dockerfile(repo, found)
    _render(docs, found)
    return found


def _helm_render(repo: Path) -> list[dict]:
    chart = repo / "kubernetes" / "chart"
    out = subprocess.run(  # noqa: S603 - fixed argv, no shell
        ["helm", "template", "mr-server-management", str(chart), "-n", "server-management",
         "-f", str(chart / "ci" / "test-values.yaml")],
        capture_output=True, text=True, check=True, env={**os.environ, "KUBECONFIG": os.devnull},
    )  # fmt: skip
    return [d for d in yaml.safe_load_all(out.stdout) if d]


def main(argv: list[str] | None = None, docs: list[dict] | None = None) -> int:
    p = argparse.ArgumentParser(prog="check-readme-values.py", description=__doc__.splitlines()[0])
    p.add_argument("--repo", default=str(Path(__file__).resolve().parents[1]))
    p.add_argument("--readme")
    p.add_argument("--render", help="helm template output (default: run helm with ci/test-values.yaml)")
    args = p.parse_args(argv)
    repo = Path(args.repo)
    readme = Path(args.readme) if args.readme else repo / "README.md"
    try:
        if docs is None:
            if args.render:
                docs = [d for d in yaml.safe_load_all(Path(args.render).read_text(encoding="utf-8")) if d]
            else:
                docs = _helm_render(repo)
        text = readme.read_text(encoding="utf-8")
    except (OSError, subprocess.CalledProcessError, yaml.YAMLError) as exc:
        print(f"check-readme-values: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 2
    found = collect(repo, docs)
    total = missing = 0
    for category in sorted(found):
        for value in sorted(found[category]):
            total += 1
            if value not in text:
                missing += 1
                print(f"missing {category} {value}")
    print(f"check-readme-values: {total} values, {missing} missing")
    return 1 if missing else 0


if __name__ == "__main__":
    sys.exit(main())
