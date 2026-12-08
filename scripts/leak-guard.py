#!/usr/bin/env python3
"""Public-repo leak guard (plan 1.11). Stdlib only.

  build          --from PATH... --out FILE      extract real terms from local source files -> denylist (0600)
  scan           --denylist FILE [--repo DIR]
                 (--staged | --message-file M | --rev-range R | --pre-push | --tree)
  install-hooks  --repo DIR --denylist FILE     local pre-commit, commit-msg, pre-push hooks (untracked)

The denylist lives OUTSIDE any git work tree. Nothing here ever prints a term: build prints counts, scan
prints `location term#<line number in the denylist>`. Exit codes: 0 clean, 1 hit(s), 2 usage/setup error.
"""

from __future__ import annotations

import argparse
import json
import os
import re
import subprocess
import sys
import tempfile
from collections.abc import Iterable, Iterator
from pathlib import Path

# ----------------------------------------------------------------------------------------------- allowlist

# Names that may appear in the public repo: the two published host names, the synthetic dataset of plan
# 1.15, placeholders and the project's own identifiers.
SYNTHETIC = {
    "node-a",
    "node-b",
    "mr",
    "svcuser",
    "nasuser",
    "example",
    "example-task",
    "example-review",
    "example-inference",
    "example-general",
    "example-api",
    "example-model-a",
    "example-model-b",
    "example-cpu-1",
    "beta-llm-endpoint",
    "delta-server",
    "former-server",
    "server-inventory-api",
    "server-management",
    "mr-server-management",
    "server-lock",
    "server-registry",
    "ssh-sudo",
    "nasname.local",
    "host.containers.internal",
}
GREEK = ("alpha", "beta", "gamma", "delta", "epsilon", "zeta", "eta", "omega")
for _g in GREEK:
    SYNTHETIC.update({_g, f"mr-{_g}"})
    SYNTHETIC.update(f"mr-{_g}-{kind}" for kind in ("server", "device", "nas"))

# Plain English / generic infrastructure words. A real group named with one of these is NOT denylisted
# (plan 1.11); compound or specific names are. Extend with --dict FILE (one word per line).
_COMMON_WORDS_TEXT = """
a about access active adb admin after agent ai all also an and any api app apps archive as at audit auth
author automation available backup backups bare base benchmark beta box bridge build by cache camera
central check ci clients cloud cluster code compute config container containers control controller core
cpu daemon dashboard data database db debug default delete deploy deployment desktop dev device devices
development dns docker docs domain down edge edit embedded endpoint exception exceptions external false
fallback file files for free from game games gaming gateway general gpu grafana group groups guest hardware
hermes home host hosts hub in inference infra infrastructure internal iot is it k3s k8s kitchen kubernetes
lab laptop learning legacy linux living llm llms local lock locked login main maintenance management
master media metrics mobile model models monitor monitoring nas net network networking new no node nodes
none not note notes null of off office old on only ops or other owner pc personal phone pi player
plugin preferred primary printer private prod production proxy public purpose read registry relock remote
reserve review role root router secondary server servers service services shared sleep smart spare ssh
stack staging state status storage stream streaming sudo system task test testing the tablet to tools
true tv ubuntu unlock unlocked unused user users vault vm vms web wifi windows work worker workers
workstation write yes
"""
COMMON_WORDS: set[str] = set(_COMMON_WORDS_TEXT.split())
GENERIC_VALUES = {"locked", "unlocked", "true", "false", "null", "none", "yes", "no", "all", "n/a", "-", "?"}
IP_RE = re.compile(r"(?<![0-9.])(?:\d{1,3}\.){3}\d{1,3}(?![0-9])")
MAC_RE = re.compile(r"(?<![0-9a-f:])(?:[0-9a-f]{2}:){5}[0-9a-f]{2}(?![0-9a-f:])", re.I)
DATE_RE = re.compile(r"^\d{4}-\d{2}-\d{2}([t ][0-9:.]+)?(z|[+-]\d{2}:?\d{2})?$", re.I)
URL_HOST_RE = re.compile(r"^[a-z][a-z0-9+.-]*://(?:[^@/]*@)?(\[[^\]]+\]|[^:/?#]+)", re.I)

ID_KEYS = {
    "name",
    "names",
    "aliases",
    "alias",
    "ip",
    "group",
    "host",
    "hostname",
    "task",
    "unlocked_for",
    "previous_task",
    "exception_id",
    "id",
    "model",
    "by",
    "user",
    "preferred_for_review",
    "fallback_for_review",
    "preferred_model",
    "fallback_model",
    "record_name",
}
LENIENT_KEYS = {"task", "unlocked_for", "previous_task"}
TEXT_KEYS = {"unlocked_by_text", "added_by_text", "authorization", "purpose", "note", "notes", "description"}
LLM_KEY_HINTS = ("name", "host", "alias", "model", "ip", "mac", "user", "url", "endpoint", "group")


def is_allowed(term: str, words: set[str]) -> bool:
    t = term.strip().lower()
    if len(t) < 3 or t in SYNTHETIC or t in words or t in GENERIC_VALUES:
        return True
    if t.isdigit() or DATE_RE.match(t) or t.startswith(("/", "~", "<", "$")):
        return True
    if t.startswith(("192.0.2.", "198.51.100.", "203.0.113.", "127.", "0.", "255.")):
        return True
    return t.startswith("00:00:5e:00:53:")


# ----------------------------------------------------------------------------------------------- extraction


class Collector:
    def __init__(self, words: set[str]):
        self.words = words
        self.terms: dict[str, str] = {}  # term -> category

    def ident(self, value: object, category: str = "name", strict: bool = True) -> None:
        """strict = a name-like position (host, alias, group, user, secret name, model, id): every value that
        is not allowlisted is a term. Lenient (free-form positions such as task ids, heading words, table
        role cells, unknown keys): plain words and compounds made only of dictionary words are skipped."""
        if isinstance(value, list | tuple):
            for v in value:
                self.ident(v, category, strict)
            return
        if not isinstance(value, str):
            return
        v = value.strip().strip("`*\"'")
        if not v:
            return
        host = URL_HOST_RE.match(v)
        if host:
            self.ident(host.group(1), "url-host", strict)
            self.network(v)
            return
        if re.search(r"\s", v):
            self.text(v)
            return
        self.network(v)
        if is_allowed(v, self.words):
            return
        if not strict:
            parts = [p for p in re.split(r"[-_./:]+", v.lower()) if p]
            if v.isalpha() or all(p in self.words or len(p) < 3 for p in parts):
                return
        self.terms.setdefault(v.lower(), category)

    def text(self, value: object) -> None:
        if not isinstance(value, str):
            return
        self.network(value)
        words = value.split()
        if len(words) < 4:
            for w in words:
                w = w.strip(".,;:!?()[]{}\"'`*")
                specific = re.search(r"[0-9_-]", w)  # specific tokens only, never plain words
                if (
                    specific
                    and re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9._-]*", w)
                    and not is_allowed(w, self.words)
                ):
                    self.terms.setdefault(w.lower(), "text-token")
            return
        for i in range(len(words) - 3):
            shingle = " ".join(words[i : i + 4]).lower()
            core = [w.strip(".,;:!?()[]{}\"'`*").lower() for w in words[i : i + 4]]
            if len(shingle) < 15 or all(c in self.words or len(c) < 3 for c in core):
                continue
            self.terms.setdefault(shingle, "shingle")

    def network(self, value: str) -> None:
        for ip in IP_RE.findall(value):
            if not is_allowed(ip, self.words):
                self.terms.setdefault(ip, "ip")
        for mac in MAC_RE.findall(value):
            if not is_allowed(mac, self.words):
                self.terms.setdefault(mac.lower(), "mac")

    def keyed(self, key: str, value: object) -> None:
        k = key.lower()
        if k in TEXT_KEYS:
            self.text(value if isinstance(value, str) else "")
        elif k in ID_KEYS - LENIENT_KEYS or k.endswith(("_url", "url")):
            self.ident(value, k)
        elif isinstance(value, str):
            self.ident(value, k, strict=False)
        elif isinstance(value, list):
            self.ident([v for v in value if isinstance(v, str)], k, strict=False)


def _json_or_str(raw: str) -> object:
    raw = raw.strip()
    try:
        return json.loads(raw)
    except ValueError:
        return raw.strip("\"'")


def extract_registry(text: str, c: Collector) -> None:
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = re.match(r"^\s*-?\s*([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", line)
        if not m or not m.group(2):
            continue
        key = m.group(1)
        if key in {"version", "default_state", "state"}:
            continue
        c.keyed(key, _json_or_str(re.sub(r"\s+#.*$", "", m.group(2))))


def extract_audit(text: str, c: Collector) -> None:
    for line in text.splitlines():
        try:
            rec = json.loads(line)
        except ValueError:
            c.network(line)
            continue
        if isinstance(rec, dict):
            for k, v in rec.items():
                if k not in {"ts", "action", "state", "previous_state", "all"}:
                    c.keyed(k, v)


def extract_ssh_config(text: str, c: Collector) -> None:
    in_groups = False
    for line in text.splitlines():
        s = line.strip()
        g = re.match(r"^#\s*=+\s*GROUP:\s*(.+?)\s*=+\s*$", s)
        if g:
            in_groups = True
            c.ident(g.group(1), "group")
            continue
        if not s:
            continue
        if s.startswith("#"):
            if in_groups:
                c.text(s.lstrip("#").strip())
            continue
        parts = s.split(None, 1)
        key = parts[0].lower()
        val = parts[1] if len(parts) > 1 else ""
        if key == "host":
            c.ident([p for p in val.split() if "*" not in p and "?" not in p], "host")
        elif key in {"hostname", "user", "hostkeyalias"}:
            c.ident(val, key)
        elif key == "identityfile":
            c.ident(os.path.basename(val), "keyfile")
        else:
            c.network(val)


def extract_ssh_sudo(text: str, c: Collector) -> None:
    start = text.find("HOSTS = {")
    if start < 0:
        c.network(text)
        return
    end = text.find("\n", text.find("PASSWORD_LOGIN", start))
    region = text[start : end if end > 0 else len(text)]
    for line in region.splitlines():
        s = line.strip()
        if s.startswith("#"):
            c.text(s.lstrip("#").strip())
            continue
        for q in re.findall(r"\"([^\"]+)\"|'([^']+)'", s):
            c.ident(q[0] or q[1], "ssh-sudo")


def extract_llm_registry(text: str, c: Collector) -> None:
    for line in text.splitlines():
        m = re.match(r"^\s*-?\s*([A-Za-z_][A-Za-z0-9_-]*):\s*(.+)$", line)
        if m and any(h in m.group(1).lower() for h in LLM_KEY_HINTS):
            val = re.sub(r"\s+#.*$", "", m.group(2)).strip()
            if val and val[0] in "[{":
                c.ident([v.strip(" \"'") for v in val.strip("[]{}").split(",")], m.group(1))
            else:
                c.ident(val.strip("\"'"), m.group(1))
        else:
            c.network(line)


def extract_markdown(text: str, c: Collector) -> None:
    lines = text.splitlines()
    for i, line in enumerate(lines):
        s = line.strip()
        if not s:
            continue
        h = re.match(r"^(#{2,6})\s+(.+)$", s)
        if h:
            heading = h.group(2).strip()
            if " " in heading:
                c.text(heading)
                for tok in heading.split():
                    c.ident(tok.strip("()[]:,`*"), "heading-token", strict=False)
            else:
                c.ident(heading, "heading")
            continue
        if s.startswith("|"):
            if re.fullmatch(r"\|[\s:|-]+\|?", s):
                continue
            nxt = lines[i + 1].strip() if i + 1 < len(lines) else ""
            if re.fullmatch(r"\|[\s:|-]+\|?", nxt):  # header row
                continue
            # Host | IP | User columns are names; Access / Role / Status cells are free-form.
            for col, cell in enumerate(s.strip("|").split("|")):
                c.ident(cell.strip(), "table", strict=col < 3)
            continue
        c.text(s.lstrip("#>-* ").strip())


def kind_of(path: str) -> str:
    base = os.path.basename(path).lower()
    if base == "registry.yaml":
        return "registry"
    if base == "audit.log":
        return "audit"
    if base == "config" or base.endswith("ssh_config"):
        return "ssh_config"
    if base == "ssh-sudo":
        return "ssh_sudo"
    if base == "servers.yaml":
        return "llm"
    if base.endswith(".md"):
        return "markdown"
    return "generic"


EXTRACTORS = {
    "registry": extract_registry,
    "audit": extract_audit,
    "ssh_config": extract_ssh_config,
    "ssh_sudo": extract_ssh_sudo,
    "llm": extract_llm_registry,
    "markdown": extract_markdown,
    "generic": lambda text, c: c.network(text),
}


def inside_git_work_tree(path: Path) -> bool:
    return any((parent / ".git").exists() for parent in [path, *path.parents])


def cmd_build(args: argparse.Namespace) -> int:
    out = Path(os.path.abspath(args.out))
    if inside_git_work_tree(out.parent):
        print(
            "leak-guard: refusing --out inside a git work tree (the denylist must stay local)",
            file=sys.stderr,
        )
        return 2
    words = set(COMMON_WORDS)
    if args.dict:
        words.update(w.strip().lower() for w in Path(args.dict).read_text(encoding="utf-8").splitlines())
    c = Collector(words)
    for src in args.sources:
        kind = kind_of(src)
        with open(src, encoding="utf-8", errors="replace") as fh:  # read-only
            EXTRACTORS[kind](fh.read(), c)
        print(f"leak-guard: read 1 {kind} source")
    terms = sorted(c.terms)
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    fd, tmp = tempfile.mkstemp(dir=out.parent, prefix=".denylist.")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("".join(t + "\n" for t in terms))
        os.replace(tmp, out)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise
    counts: dict[str, int] = {}
    for cat in c.terms.values():
        counts[cat] = counts.get(cat, 0) + 1
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"leak-guard: wrote {len(terms)} terms (mode 0600) [{summary}]")
    return 0


# ----------------------------------------------------------------------------------------------- scanning


class Matcher:
    """Case-insensitive matcher; terms shorter than 5 chars match whole words only."""

    def __init__(self, terms: list[str]):
        self.index = {}
        for i, t in enumerate(terms, start=1):
            norm = re.sub(r"\s+", " ", t.strip().lower())
            if norm:
                self.index.setdefault(norm, i)
        longs = sorted((t for t in self.index if len(t) >= 5), key=len, reverse=True)
        shorts = sorted((t for t in self.index if len(t) < 5), key=len, reverse=True)
        parts = []
        if longs:
            parts.append("|".join(re.escape(t) for t in longs))
        if shorts:
            parts.append(r"(?<![a-z0-9_])(?:" + "|".join(re.escape(t) for t in shorts) + r")(?![a-z0-9_])")
        self.regex = re.compile("|".join(f"(?:{p})" for p in parts)) if parts else None

    def hits_in(self, line: str) -> list[int]:
        if self.regex is None:
            return []
        norm = re.sub(r"\s+", " ", line.lower())
        found: list[int] = []
        pos = 0
        while pos <= len(norm):
            m = self.regex.search(norm, pos)
            if not m:
                break
            idx = self.index[m.group(0)]
            if idx not in found:
                found.append(idx)
            pos = m.start() + 1
        return found

    def scan_lines(self, label: str, lines: Iterable[tuple[int, str] | str]) -> Iterator[str]:
        for n, item in enumerate(lines, start=1):
            line_no, line = item if isinstance(item, tuple) else (n, item)
            for idx in self.hits_in(line):
                yield f"{label}:{line_no} term#{idx}"


def git(repo: str, *args: str) -> str:
    res = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {res.stderr.decode(errors='replace').strip()}")
    return res.stdout.decode("utf-8", errors="replace")


def added_lines(diff: str) -> Iterator[tuple[str, int, str]]:
    """(file, new line number, text) for every added line of a -U0 diff."""
    path, line_no = "?", 0
    for raw in diff.splitlines():
        if raw.startswith("+++ "):
            target = raw[4:]
            path = target[2:] if target.startswith("b/") else target
        elif raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            line_no = int(m.group(1)) if m else 0
        elif raw.startswith("+") and not raw.startswith("+++"):
            yield path, line_no, raw[1:]
            line_no += 1


def scan_diff(m: Matcher, diff: str, prefix: str = "") -> list[str]:
    hits = []
    for path, line_no, text in added_lines(diff):
        hits.extend(f"{prefix}{path}:{line_no} term#{i}" for i in m.hits_in(text))
    return hits


def scan_paths(m: Matcher, paths: list[str], prefix: str = "") -> list[str]:
    hits = []
    for p in paths:
        hits.extend(f"{prefix}{p}:path term#{i}" for i in m.hits_in(p))
        if os.path.basename(p) == "denylist.txt":
            hits.append(f"{prefix}{p}:path denylist-file")
    return hits


def scan_staged(m: Matcher, repo: str) -> list[str]:
    names = [
        p for p in git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT").split("\0") if p
    ]
    diff = git(repo, "diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--text")
    return scan_paths(m, names) + scan_diff(m, diff)


def current_branch(repo: str) -> str:
    res = subprocess.run(
        ["git", "-C", repo, "symbolic-ref", "--short", "-q", "HEAD"], capture_output=True, check=False
    )
    return res.stdout.decode(errors="replace").strip()


def scan_message(m: Matcher, repo: str, message_file: str) -> list[str]:
    text = Path(message_file).read_text(encoding="utf-8", errors="replace")
    hits = list(m.scan_lines("commit-message", text.splitlines()))
    branch = current_branch(repo)
    hits.extend(f"branch-name:1 term#{i}" for i in m.hits_in(branch))
    return hits


def scan_range(m: Matcher, repo: str, rev_args: list[str]) -> list[str]:
    hits = []
    for sha in git(repo, "rev-list", *rev_args).split():
        short = sha[:7]
        msg = git(repo, "log", "-1", "--format=%B", sha)
        hits.extend(f"{short}:commit-message:{n} term#{i}" for n, i in _iter_line_hits(m, msg))
        diff = git(repo, "show", "-U0", "--no-color", "--no-ext-diff", "--text", "--format=", sha)
        names = [p for p in git(repo, "show", "--name-only", "-z", "--format=", sha).split("\0") if p.strip()]
        hits.extend(scan_paths(m, [p.strip() for p in names], prefix=f"{short}:"))
        hits.extend(scan_diff(m, diff, prefix=f"{short}:"))
    return hits


def _iter_line_hits(m: Matcher, text: str) -> Iterator[tuple[int, int]]:
    for n, line in enumerate(text.splitlines(), start=1):
        for i in m.hits_in(line):
            yield n, i


def scan_pre_push(m: Matcher, repo: str, stdin: str) -> list[str]:
    hits = []
    zero = "0" * 40
    for line in stdin.splitlines():
        parts = line.split()
        if len(parts) != 4:
            continue
        local_ref, local_sha, remote_ref, remote_sha = parts
        hits.extend(f"ref:{n} term#{i}" for n, i in _iter_line_hits(m, f"{local_ref}\n{remote_ref}"))
        if set(local_sha) == {"0"}:
            continue
        if remote_sha == zero or set(remote_sha) == {"0"}:
            rev_args = [local_sha, "--not", "--remotes"]
        else:
            rev_args = [f"{remote_sha}..{local_sha}"]
        hits.extend(scan_range(m, repo, rev_args))
    return hits


def scan_tree(m: Matcher, repo: str) -> list[str]:
    hits = []
    for p in [p for p in git(repo, "ls-files", "-z").split("\0") if p]:
        hits.extend(scan_paths(m, [p]))
        full = Path(repo) / p
        if not full.is_file():
            continue
        text = full.read_bytes().decode("utf-8", errors="replace")
        hits.extend(m.scan_lines(p, text.splitlines()))
    return hits


def load_denylist(path: str) -> Matcher | None:
    p = Path(path)
    if not p.is_file():
        return None
    return Matcher(p.read_text(encoding="utf-8").splitlines())


def cmd_scan(args: argparse.Namespace) -> int:
    m = load_denylist(args.denylist)
    if m is None:
        print("leak-guard: denylist missing; refusing (fail closed)", file=sys.stderr)
        return 2
    repo = os.path.abspath(args.repo)
    try:
        if args.staged:
            hits = scan_staged(m, repo)
        elif args.message_file:
            hits = scan_message(m, repo, args.message_file)
        elif args.rev_range:
            hits = scan_range(m, repo, [args.rev_range])
        elif args.pre_push:
            hits = scan_pre_push(m, repo, sys.stdin.read())
        else:
            hits = scan_tree(m, repo)
    except (RuntimeError, OSError) as exc:
        print(f"leak-guard: scan failed ({exc.__class__.__name__}); refusing (fail closed)", file=sys.stderr)
        return 2
    for h in hits:
        print(h)
    if hits:
        print(f"leak-guard: {len(hits)} denylisted value(s) found; see the lines above", file=sys.stderr)
        return 1
    print("leak-guard: 0 hits")
    return 0


# ----------------------------------------------------------------------------------------------- hooks

HOOK = """#!/bin/sh
# Installed by scripts/leak-guard.py install-hooks (local only, never tracked). Fails closed.
exec {py} {guard} scan --denylist {denylist} --repo "$(git rev-parse --show-toplevel)" {mode}
"""
HOOK_MODES = {"pre-commit": "--staged", "commit-msg": '--message-file "$1"', "pre-push": "--pre-push"}


def _sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def cmd_install_hooks(args: argparse.Namespace) -> int:
    repo = Path(os.path.abspath(args.repo))
    hooks = Path(git(str(repo), "rev-parse", "--absolute-git-dir").strip()) / "hooks"
    denylist = Path(os.path.abspath(args.denylist))
    if inside_git_work_tree(denylist.parent) and denylist.is_relative_to(repo):
        print("leak-guard: denylist must live outside the repository", file=sys.stderr)
        return 2
    hooks.mkdir(parents=True, exist_ok=True)
    guard = Path(os.path.abspath(__file__))
    for name, mode in HOOK_MODES.items():
        body = HOOK.format(
            py=_sh_quote(args.python or sys.executable),
            guard=_sh_quote(str(guard)),
            denylist=_sh_quote(str(denylist)),
            mode=mode,
        )
        target = hooks / name
        target.write_text(body, encoding="utf-8")
        os.chmod(target, 0o700)
    print(f"leak-guard: installed {len(HOOK_MODES)} hooks")
    return 0


# ----------------------------------------------------------------------------------------------- cli


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="leak-guard.py", description="Public-repo leak guard (plan 1.11).")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the local denylist (0600) from source files, read-only")
    b.add_argument("--from", dest="sources", nargs="+", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--dict", help="extra allowlist words, one per line")
    s = sub.add_parser("scan", help="scan staged diff / message / range / tree; exit 1 on any hit")
    s.add_argument("--denylist", required=True)
    s.add_argument("--repo", default=".")
    g = s.add_mutually_exclusive_group(required=True)
    g.add_argument("--staged", action="store_true")
    g.add_argument("--message-file")
    g.add_argument("--rev-range")
    g.add_argument("--pre-push", action="store_true", help="read git pre-push stdin")
    g.add_argument("--tree", action="store_true")
    h = sub.add_parser("install-hooks", help="install pre-commit, commit-msg and pre-push hooks")
    h.add_argument("--repo", required=True)
    h.add_argument("--denylist", required=True)
    h.add_argument("--python", help="interpreter for the hooks (default: this one)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    return {"build": cmd_build, "scan": cmd_scan, "install-hooks": cmd_install_hooks}[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
