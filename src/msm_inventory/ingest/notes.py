"""Structured notes -> msm-proposals/1 (plan 1.9, A2; T38; T23-FFIX-3). Stdlib only.

extract(text, relpath, kind="vault", known=None) -> {"format": "msm-proposals/1", "proposals": [{id,
host, field,
value, source, confidence}]} from the structured parts under a host heading:
- `### <host> (<free text>)`: the FIRST token is the host when it is a known host (the names in the first
column
  of the file's tables, or KNOWN) - other `###` headings and every `#`/`##` heading end the host section;
- bullet lines `- **Key:** value` and two-column `| Key | Value |` table rows (confidence high);
- `[[Target]]` / `[[Target|label]]` wikilinks (field doc_link, confidence medium).
Group tables are import data (T23) and give no proposals. Field names: KEY_MAP, else `attributes.<slug>`.
source = `vault:<relpath>#<host>:L<line>` (kind vault) or `skill:<relpath>#<host>:L<line>` (kind skill).

Credentials are never copied (B16:n1): a bullet / row whose KEY is secret-named (secret_guard.is_secret_key on
the key and its slug: password, token, api key, ...) or whose VALUE is secret-shaped (secret_guard.
is_secret_value), and a wikilink target that is secret-shaped, give no proposal; the document's `skipped`
lists
their line numbers only (extract-notes prints them and drops the key before writing the file). Lines longer
than MAX_LINE are not matched at all (B16:n2) and are skipped the same way when they sit in a host section.
"""

from __future__ import annotations

import os
import re

from msm_inventory import secret_guard

FORMAT = "msm-proposals/1"
KEY_MAP = {
    "cpu": "hardware.cpu",
    "gpu": "hardware.gpu",
    "ram": "hardware.memory_mb",
    "memory": "hardware.memory_mb",
    "arch": "hardware.arch",
    "os": "os.os_name",
    "kernel": "os.kernel",
    "mac": "interface.mac",
    "role": "role",
    "status": "status",
    "hostname": "device_hostname",
    "purpose": "purpose_restriction",
}
_HOST_RE = re.compile(r"[a-z0-9][a-z0-9._-]{0,62}")
_BULLET_RE = re.compile(r"^\s*[-*] \*\*([^*]{1,60}?):?\*\*:?\s*(\S.*)$")
MAX_LINE = 4000
_ROW_RE = re.compile(r"^\|([^|]+)\|([^|]+)\|\s*$")
_LINK_RE = re.compile(r"\[\[([^\]|#\n]{1,200})(?:[#|][^\]\n]{0,200})?\]\]")  # bounded scan per start
_SEP_RE = re.compile(r"^\|[\s:|-]+\|\s*$")


def _slug(key: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", key.strip().lower()).strip("_")


def field_for(key: str) -> str | None:
    slug = _slug(key)
    if not slug:
        return None
    return KEY_MAP.get(slug, f"attributes.{slug}")


def known_hosts(text: str) -> set[str]:
    """First-column cells of every markdown table row (the group tables)."""
    out = set()
    for line in text.splitlines():
        if line.startswith("|") and not _SEP_RE.match(line):
            cell = line.strip("|").split("|", 1)[0].strip().strip("`")
            if _HOST_RE.fullmatch(cell):
                out.add(cell)
    return out


def secret_line(key: str | None, value: str) -> bool:
    """B16:n1: True when a key/value pair must never be copied: a secret-named key or secret-shaped value."""
    if key is not None and (secret_guard.is_secret_key(key) or secret_guard.is_secret_key(_slug(key))):
        return True
    return secret_guard.is_secret_value(value) or (key is not None and secret_guard.is_secret_value(key))


def extract(text: str, relpath: str, kind: str = "vault", known: set[str] | None = None) -> dict:  # noqa: C901
    known = set(known or ()) | known_hosts(text)
    proposals: list[dict] = []
    skipped: list[int] = []
    host = None

    def add(field: str | None, value: str, n: int, confidence: str, key: str | None = None) -> None:
        value = value.strip()
        if field and value and secret_line(key, value):
            if n not in skipped:
                skipped.append(n)
            return
        if field and value:
            proposals.append(
                {
                    "id": f"n{len(proposals) + 1}",
                    "host": host,
                    "field": field,
                    "value": value,
                    "source": f"{kind}:{relpath}#{host}:L{n}",
                    "confidence": confidence,
                }
            )

    table_head = False
    for n, line in enumerate(text.splitlines(), 1):
        if line.startswith("#"):
            host, table_head = None, False
            if line.startswith("### "):
                words = line[4:].split()
                token = words[0] if words else ""
                if _HOST_RE.fullmatch(token) and (not known or token in known):
                    host = token
            continue
        if host is None:
            continue
        if len(line) > MAX_LINE:  # B16:n2: never run the patterns on an overlong line
            skipped.append(n)
            continue
        m = _BULLET_RE.match(line)
        if m:
            add(field_for(m.group(1)), m.group(2), n, "high", key=m.group(1))
        row = _ROW_RE.match(line)
        if row and not _SEP_RE.match(line):
            if not table_head:  # the header row of a key/value table
                table_head = True
            else:
                add(field_for(row.group(1)), row.group(2), n, "high", key=row.group(1))
        elif not line.startswith("|"):
            table_head = False
        for target in _LINK_RE.findall(line):
            add("doc_link", target, n, "medium")
    return {"format": FORMAT, "proposals": proposals, "skipped": skipped}


def extract_skills(root: str, known: set[str], skipped: list[str] | None = None) -> list[dict]:
    """Proposals from <root>/<skill>/references/*.md (source skill:<skill>/references/<file>#<host>:L<n>)."""
    out: list[dict] = []
    for skill in sorted(os.listdir(root)) if os.path.isdir(root) else []:
        refs = os.path.join(root, skill, "references")
        if not os.path.isdir(refs):
            continue
        for name in sorted(f for f in os.listdir(refs) if f.endswith(".md")):
            try:
                with open(os.path.join(refs, name), encoding="utf-8") as fh:
                    text = fh.read()
            except (OSError, UnicodeDecodeError):
                continue
            doc = extract(text, f"{skill}/references/{name}", kind="skill", known=known)
            out += doc["proposals"]
            if skipped is not None:
                skipped += [f"{skill}/references/{name}:L{n}" for n in doc["skipped"]]
    return out
