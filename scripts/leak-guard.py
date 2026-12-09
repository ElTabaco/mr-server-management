#!/usr/bin/env python3
"""Public-repo leak guard (plan 1.11). Stdlib only.

  build          --from PATH... --out FILE [--force]   extract real terms from local source files -> denylist
                 (0600, dir 0700) + seal. Refuses 0 terms always, and a shrink below 90 % of the existing
                 denylist without --force. A `*.terms` source is a local list of literal terms (one per line,
                 `#` comments) for values no live file carries (B18-D1: the NFS export directory).
  seal           --denylist FILE                      record term count + sha256 of an existing denylist
  scan           --denylist FILE [--repo DIR]
                 (--staged | --message-file M | --rev-range R | --pre-push | --tree)
  install-hooks  --repo DIR --denylist FILE [--force]  local pre-commit, commit-msg, pre-push hooks

The denylist lives OUTSIDE any git work tree. Nothing here ever prints a term: build prints counts, scan
prints `location term#<line number in the denylist>`; a path that itself contains a term is printed
as `path#<sha256 prefix>`. Exit codes: 0 clean, 1 hit(s), 2 usage/setup error (fail closed: a missing, empty
or changed-since-seal denylist, a git error).

Covered channels: staged diff + paths + author/committer identity (pre-commit), commit message + branch
name (commit-msg), every pushed commit's message, identity, paths and diff, ref names and annotated tag
objects (pre-push). NOT covered: git notes, `--no-verify`, GitHub web edits (CI runs
scripts/check-no-real-values.sh for generic patterns only).

install-hooks refuses when core.hooksPath is set (the hooks would never run) and refuses to replace a hook
it did not write unless --force (then it keeps a `<hook>.pre-leak-guard` backup). The hooks run a PINNED
copy of this script, stored next to the denylist (outside the repo), so a later edit of the working tree
copy cannot weaken the guard in force; re-run install-hooks after updating the guard.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import shutil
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


def extract_terms(text: str, c: Collector) -> None:
    """A local `*.terms` file (B18-D1): one literal term per line, `#` comments and blank lines skipped. For
    deploy-time values no live source carries (e.g. the NFS export directory), so a rebuild keeps them."""
    for line in text.splitlines():
        term = line.strip()
        if term and not term.startswith("#"):
            c.terms.setdefault(term.lower(), "terms")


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
    if base.endswith(".terms"):
        return "terms"
    return "generic"


EXTRACTORS = {
    "registry": extract_registry,
    "audit": extract_audit,
    "ssh_config": extract_ssh_config,
    "ssh_sudo": extract_ssh_sudo,
    "llm": extract_llm_registry,
    "markdown": extract_markdown,
    "generic": lambda text, c: c.network(text),
    "terms": lambda text, c: extract_terms(text, c),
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
    if not terms:
        print("leak-guard: 0 terms extracted; refusing to write an empty denylist", file=sys.stderr)
        return 2
    old = _term_count(out) if out.is_file() else 0
    if len(terms) < old * SHRINK_LIMIT and not args.force:
        print(
            f"leak-guard: new denylist has {len(terms)} terms, the existing one {old}; refusing a shrink "
            "below 90 % without --force (wrong or moved source files?)",
            file=sys.stderr,
        )
        return 2
    out.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
    os.chmod(out.parent, 0o700)
    data = "".join(t + "\n" for t in terms).encode("utf-8")
    _write_private(out, data)
    _write_seal(out, data)
    counts: dict[str, int] = {}
    for cat in c.terms.values():
        counts[cat] = counts.get(cat, 0) + 1
    summary = ", ".join(f"{k}={v}" for k, v in sorted(counts.items()))
    print(f"leak-guard: wrote {len(terms)} terms (mode 0600) [{summary}]")
    return 0


SHRINK_LIMIT = 0.9


def _term_count(path: Path) -> int:
    return sum(1 for line in path.read_text(encoding="utf-8").splitlines() if line.strip())


def _write_private(path: Path, data: bytes) -> None:
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=f".{path.name}.")
    try:
        os.fchmod(fd, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
        os.replace(tmp, path)
    except BaseException:
        if os.path.exists(tmp):
            os.unlink(tmp)
        raise


def _seal_path(denylist: Path) -> Path:
    return denylist.with_name(denylist.name + ".seal")


def _write_seal(denylist: Path, data: bytes) -> None:
    count = sum(1 for line in data.decode("utf-8").splitlines() if line.strip())
    seal = {"terms": count, "sha256": hashlib.sha256(data).hexdigest()}
    _write_private(_seal_path(denylist), (json.dumps(seal) + "\n").encode("utf-8"))


def cmd_seal(args: argparse.Namespace) -> int:
    deny = Path(os.path.abspath(args.denylist))
    if not deny.is_file() or _term_count(deny) == 0:
        print("leak-guard: denylist missing or empty; nothing to seal", file=sys.stderr)
        return 2
    _write_seal(deny, deny.read_bytes())
    print(f"leak-guard: sealed {_term_count(deny)} terms")
    return 0


# ----------------------------------------------------------------------------------------------- scanning


class Matcher:
    """Case-insensitive literal matcher; terms shorter than 5 chars match whole words only.

    Speed (B1:a6): one dict lookup per character instead of a 4500-way regex alternation. Long terms are
    indexed by their first 5 characters, short terms by their full text; every candidate is confirmed with
    startswith. Semantics equal the old regex (substring for long terms, word-bounded for short ones), but
    overlapping terms are all reported.
    """

    GRAM = 5

    def __init__(self, terms: list[str]):
        self.index: dict[str, int] = {}
        for i, t in enumerate(terms, start=1):
            norm = re.sub(r"\s+", " ", t.strip().lower())
            if norm:
                self.index.setdefault(norm, i)
        self.longs: dict[str, list[str]] = {}
        self.shorts: dict[int, set[str]] = {}
        for t in self.index:
            if len(t) >= self.GRAM:
                self.longs.setdefault(t[: self.GRAM], []).append(t)
            else:
                self.shorts.setdefault(len(t), set()).add(t)
        for bucket in self.longs.values():
            bucket.sort(key=len, reverse=True)
        self.short_lengths = sorted(self.shorts)

    def __len__(self) -> int:
        return len(self.index)

    def hits_in(self, line: str) -> list[int]:
        if not self.index:
            return []
        norm = re.sub(r"\s+", " ", line.lower())
        found: list[int] = []
        longs, shorts, gram, size = self.longs, self.shorts, self.GRAM, len(norm)
        for pos in range(size):
            bucket = longs.get(norm[pos : pos + gram])
            if bucket:
                for t in bucket:
                    if norm.startswith(t, pos):
                        idx = self.index[t]
                        if idx not in found:
                            found.append(idx)
            if self.short_lengths and (pos == 0 or not _word_char(norm[pos - 1])):
                for n in self.short_lengths:
                    cand = norm[pos : pos + n]
                    if cand in shorts[n] and (pos + n >= size or not _word_char(norm[pos + n])):
                        idx = self.index[cand]
                        if idx not in found:
                            found.append(idx)
        return found

    def scan_lines(self, label: str, lines: Iterable[tuple[int, str] | str]) -> Iterator[str]:
        for n, item in enumerate(lines, start=1):
            line_no, line = item if isinstance(item, tuple) else (n, item)
            for idx in self.hits_in(line):
                yield f"{label}:{line_no} term#{idx}"

    def label(self, path: str) -> str:
        """A printable location for PATH: hashed when the path itself contains a term (B1:r7)."""
        if self.hits_in(path):
            return "path#" + hashlib.sha256(path.encode("utf-8")).hexdigest()[:12]
        return path


def _word_char(ch: str) -> bool:
    return ch.isascii() and (ch.isalnum() or ch == "_")


def git(repo: str, *args: str) -> str:
    res = subprocess.run(["git", "-C", repo, *args], capture_output=True, check=False)
    if res.returncode != 0:
        raise RuntimeError(f"git {args[0]} failed: {res.stderr.decode(errors='replace').strip()}")
    return res.stdout.decode("utf-8", errors="replace")


def added_lines(diff: str) -> Iterator[tuple[str, int, str]]:
    """(file, new line number, text) for every added line of a -U0 diff (B1:r1).

    State machine: `--- `/`+++ ` are file headers only between a `diff --git` line and the first `@@` of
    that file; inside a hunk EVERY line that starts with `+` is content, also `+++ x` (content `++ x`).
    """
    path, line_no, in_hunk = "?", 0, False
    for raw in diff.splitlines():
        if (
            raw.startswith("diff --git ")
            or raw.startswith("diff --cc ")
            or raw.startswith("diff --combined ")
        ):
            in_hunk, path = False, "?"
            continue
        if raw.startswith("@@"):
            m = re.search(r"\+(\d+)", raw)
            line_no, in_hunk = (int(m.group(1)) if m else 0), True
            continue
        if not in_hunk:
            if raw.startswith("+++ "):
                target = raw[4:]
                path = target[2:] if target.startswith("b/") else target
            continue
        if raw.startswith("+"):
            yield path, line_no, raw[1:]
            line_no += 1


def scan_diff(m: Matcher, diff: str, prefix: str = "") -> list[str]:
    hits = []
    labels: dict[str, str] = {}
    for path, line_no, text in added_lines(diff):
        label = labels.setdefault(path, m.label(path))
        hits.extend(f"{prefix}{label}:{line_no} term#{i}" for i in m.hits_in(text))
    return hits


def scan_paths(m: Matcher, paths: list[str], prefix: str = "") -> list[str]:
    hits = []
    for p in paths:
        label = m.label(p)
        hits.extend(f"{prefix}{label}:path term#{i}" for i in m.hits_in(p))
        if os.path.basename(p) == "denylist.txt":
            hits.append(f"{prefix}{label}:path denylist-file")
    return hits


def scan_staged(m: Matcher, repo: str) -> list[str]:
    names = [
        p for p in git(repo, "diff", "--cached", "--name-only", "-z", "--diff-filter=ACMRT").split("\0") if p
    ]
    diff = git(repo, "diff", "--cached", "-U0", "--no-color", "--no-ext-diff", "--text")
    ident = "\n".join(git(repo, "var", v).strip() for v in ("GIT_AUTHOR_IDENT", "GIT_COMMITTER_IDENT"))
    hits = [f"identity:{n} term#{i}" for n, i in _iter_line_hits(m, ident)]
    return hits + scan_paths(m, names) + scan_diff(m, diff)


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
        ident = git(repo, "log", "-1", "--format=%an%n%ae%n%cn%n%ce", sha)
        hits.extend(f"{short}:identity:{n} term#{i}" for n, i in _iter_line_hits(m, ident))
        merges = "--diff-merges=first-parent"  # merges: what they bring in, as a plain (non-combined) diff
        diff = git(repo, "show", merges, "-U0", "--no-color", "--no-ext-diff", "--text", "--format=", sha)
        names = [
            p
            for p in git(repo, "show", merges, "--name-only", "-z", "--format=", sha).split("\0")
            if p.strip()
        ]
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
        if git(repo, "cat-file", "-t", local_sha).strip() == "tag":
            tag = git(repo, "cat-file", "-p", local_sha)
            hits.extend(f"tag:{n} term#{i}" for n, i in _iter_line_hits(m, tag))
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
        hits.extend(m.scan_lines(m.label(p), text.splitlines()))
    return hits


class DenylistError(Exception):
    """The denylist cannot be trusted; scanning refuses (fail closed)."""


def load_denylist(path: str) -> Matcher:
    p = Path(path)
    if not p.is_file():
        raise DenylistError("denylist missing")
    data = p.read_bytes()
    terms = data.decode("utf-8").splitlines()
    m = Matcher(terms)
    if len(m) == 0:
        raise DenylistError("denylist is empty or blank")
    seal = _seal_path(p)
    if not seal.is_file():  # B3:r8: a deleted seal must not switch the integrity check off
        raise DenylistError("denylist seal missing; re-run build or seal")
    try:
        recorded = json.loads(seal.read_text(encoding="utf-8"))
    except ValueError:
        raise DenylistError("denylist seal unreadable; re-run build or seal") from None
    if not isinstance(recorded, dict) or recorded.get("sha256") != hashlib.sha256(data).hexdigest():
        raise DenylistError("denylist changed since its seal; re-run build or seal")
    return m


def cmd_scan(args: argparse.Namespace) -> int:
    try:
        m = load_denylist(args.denylist)
    except (DenylistError, OSError, UnicodeDecodeError) as exc:
        reason = exc if isinstance(exc, DenylistError) else exc.__class__.__name__
        print(f"leak-guard: {reason}; refusing (fail closed)", file=sys.stderr)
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

HOOK_MARKER = "# Installed by scripts/leak-guard.py install-hooks"
HOOK = (
    HOOK_MARKER
    + """ (local only, never tracked). Fails closed.
exec {py} {guard} scan --denylist {denylist} --repo "$(git rev-parse --show-toplevel)" {mode}
"""
)
HOOK_MODES = {"pre-commit": "--staged", "commit-msg": '--message-file "$1"', "pre-push": "--pre-push"}


def _sh_quote(value: str) -> str:
    return "'" + value.replace("'", "'\"'\"'") + "'"


def cmd_install_hooks(args: argparse.Namespace) -> int:
    repo = Path(os.path.abspath(args.repo))
    denylist = Path(os.path.abspath(args.denylist))
    if inside_git_work_tree(denylist.parent) and denylist.is_relative_to(repo):
        print("leak-guard: denylist must live outside the repository", file=sys.stderr)
        return 2
    res = subprocess.run(
        ["git", "-C", str(repo), "config", "--get", "core.hooksPath"], capture_output=True, check=False
    )
    if res.returncode == 0 and res.stdout.strip():
        print(
            "leak-guard: core.hooksPath is set; hooks in .git/hooks would never run. Unset it "
            "(git config --unset core.hooksPath) or install the hooks there yourself.",
            file=sys.stderr,
        )
        return 2
    hooks = Path(git(str(repo), "rev-parse", "--absolute-git-dir").strip()) / "hooks"
    foreign = [
        n
        for n in HOOK_MODES
        if (hooks / n).exists()
        and HOOK_MARKER not in (hooks / n).read_text(encoding="utf-8", errors="replace")
    ]
    if foreign and not args.force:
        print(
            f"leak-guard: refusing to replace existing hook(s) {', '.join(foreign)} not written by "
            "leak-guard; "
            "--force keeps a <hook>.pre-leak-guard backup",
            file=sys.stderr,
        )
        return 2
    hooks.mkdir(parents=True, exist_ok=True)
    for name in foreign:
        backup = hooks / f"{name}.pre-leak-guard"
        if not backup.exists():
            shutil.copy2(hooks / name, backup)
        print(f"leak-guard: kept a backup of the existing {name} hook as {backup.name}")
    pinned = denylist.parent / "leak-guard.py"
    if Path(os.path.abspath(__file__)) != pinned:
        os.chmod(denylist.parent, 0o700)
        _write_private(pinned, Path(os.path.abspath(__file__)).read_bytes())
    for name, mode in HOOK_MODES.items():
        body = HOOK.format(
            py=_sh_quote(args.python or sys.executable),
            guard=_sh_quote(str(pinned)),
            denylist=_sh_quote(str(denylist)),
            mode=mode,
        )
        target = hooks / name
        target.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        os.chmod(target, 0o700)
    print(f"leak-guard: installed {len(HOOK_MODES)} hooks (guard pinned next to the denylist)")
    return 0


# ----------------------------------------------------------------------------------------------- cli


def parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="leak-guard.py", description="Public-repo leak guard (plan 1.11).")
    sub = p.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="build the local denylist (0600) from source files, read-only")
    b.add_argument("--from", dest="sources", nargs="+", required=True)
    b.add_argument("--out", required=True)
    b.add_argument("--dict", help="extra allowlist words, one per line")
    b.add_argument("--force", action="store_true", help="allow a shrink below 90 %% of the existing denylist")
    se = sub.add_parser("seal", help="record term count + sha256 of an existing denylist")
    se.add_argument("--denylist", required=True)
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
    h.add_argument("--force", action="store_true", help="replace foreign hooks (a backup is kept)")
    return p


def main(argv: list[str] | None = None) -> int:
    args = parser().parse_args(argv)
    commands = {"build": cmd_build, "seal": cmd_seal, "scan": cmd_scan, "install-hooks": cmd_install_hooks}
    return commands[args.cmd](args)


if __name__ == "__main__":
    sys.exit(main())
