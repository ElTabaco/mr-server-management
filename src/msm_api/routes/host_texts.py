"""Per-host text of the generated files (issue #14): vault_row cells and artifact comment_before, each written
with a required source and journaled.

- PATCH /v1/hosts/{name}/vault-row {"cells": {<column>: text | null}, "source": ...} merges the cells of the
  host's vault_row (created when missing; null removes a cell). Setting a value needs a server_groups artifact
  entry (the generator renders only those rows; none -> 422, I14:r2); nulls alone remove stale cells of a host
  without one (I14:r10). A column is one of the host group's vault columns (DEFAULT_COLUMNS when the group
  names none) except the derived ones (DERIVED_COLUMNS: Host, RAM, Disk - rendered from other facts, never
  from the cells); a stored cell outside them can only be removed.
  A value is a markdown cell (validate.check_api_markdown_cell: single line, <= 2000 characters, no HTML
  comment marker; I14 cycle 6: plain text and links written exactly as [text](https://...), [text](http://...)
  or [text](mailto:...) - validate.refuse_active_markdown, an allow-list), not blank and
  without leading/trailing whitespace (the Server-Groups parser strips cells, so such a value could not
  round-trip), never secret-shaped. At most MAX_CELLS cells per request. A value equal to the stored cell is a
  no-op and is not judged (I14 cycle 6: imported cells keep the import rule).
- PUT /v1/hosts/{name}/artifacts/{artifact} {"comment_before": [line, ...], "source": ...} replaces the
  comment lines of the host's EXISTING artifact entry (entries follow the access rule of the host routes;
  none is created here). Each line is a comment (validate.check_comment: '#' first, single line, <= 2000
  characters), never secret-shaped, at most MAX_COMMENT_LINES lines. ssh_config: the first line names one of
  the entry's Host patterns (validate.is_ssh_host_comment_start - the parser's split rule; any other first
  line would make `inventory generate` refuse the file). ssh_sudo: every line is '#' or '# text' without
  trailing whitespace (validate.check_ssh_sudo_comment - the ssh-sudo parser's line rule, I14:r1).
  server_groups (a '#' line is a Markdown heading, B6:c1b) and lock_registry (renders no host comment) take
  only an empty list.
- source (required): an msm-snapshot/2 source object {kind, ref, at} or a PREFIX:REF string parsed by
  msm_inventory.sources (owner:<date>, vault:<file>#<anchor>, survey:<host>@<UTC>, ...; at = now).
- Journal: every changed path gets one event row {kind: EVENT_KIND, action: CELL_ACTION | COMMENT_ACTION,
  detail: {path, old, new, source, by, at}, source: the source ref}; an unchanged value writes nothing.
  PERF-2: the newest JOURNAL_KEEP events per (host, path) stay; the write of a newer one deletes older ones.
  EVENT_KIND is reserved (POST /v1/events refuses it, DELETE /v1/events/{id} keeps it). The kind and the
  actions hold a ':' and so can never be a host name or alias (B12:d2 without a new reserved word).
- Host writes have no revision (no If-Match): the host row is locked FOR UPDATE for the transaction, like the
  other host routes. Refusals write nothing. Answer: the host as GET /v1/hosts/{name}.
- Errors: 404 host-not-found / artifact-entry-not-found; 422 unknown-artifact, lock-fields, invalid-vault-row,
  invalid-artifact-entry (issues with paths and rules, never a value).
"""

from __future__ import annotations

from fastapi import APIRouter, Body, Request
from psycopg.types.json import Jsonb
from pydantic import ValidationError

from msm_api import mentions, shape, snapshot_io
from msm_api.models import Source, lock_key_paths
from msm_api.routes.resources import _db, _issue, _Refused, _run, _secrets, _stamp
from msm_inventory import snapshot, sources
from msm_inventory import validate as v

router = APIRouter(tags=["hosts"])

EVENT_KIND = "host:text"
JOURNAL_KEEP = (
    20  # PERF-2: host:text events kept per (host, path); the write of a newer one prunes the oldest
)
CELL_ACTION = "vault_row:cell"
COMMENT_ACTION = "artifact:comment_before"
EVENT_ACTIONS = (CELL_ACTION, COMMENT_ACTION)
# = generators.server_groups.DEFAULT_COLUMNS / "Host" + SIZE_COLUMNS (the generators are not in the API image;
# tests/test_api_host_texts.py keeps both equal)
DEFAULT_COLUMNS = ("Host", "IP", "User", "Access", "Role/Status")
DERIVED_COLUMNS = ("Host", "RAM", "Disk")
ARTIFACTS = snapshot.ARTIFACTS  # I14:r5: one list (the snapshot contract)
COMMENTED = ("ssh_config", "ssh_sudo")  # the artifacts whose generator renders comment_before
MAX_CELLS = 64
MAX_COMMENT_LINES = 50
# PERF-3: what a body of these routes can use - {cells|comment_before, source} with a source object at most
# 3 levels deep; items, keys and strings with room above MAX_CELLS / MAX_COMMENT_LINES / TEXT_MAX so the
# specific rules still answer for a body near them. Checked before the secret scan and lock_key_paths.
LIMITS = shape.Limits(depth=3, items=256, key=4 * v.TEXT_MAX, string=4 * v.TEXT_MAX, chars=1 << 18)
VAULT_ERROR = "invalid-vault-row"
ENTRY_ERROR = "invalid-artifact-entry"


def _body(body: object, keys: tuple, error: str) -> dict:
    if not isinstance(body, dict):
        raise _Refused(422, error, issues=[_issue("$", "structure", "an object")])
    too_big = shape.refusal(body, LIMITS)  # PERF-3: cheap limits first, fixed text, nothing echoed
    if too_big:
        raise _Refused(422, error, issues=[_issue("$", "structure", too_big)])
    _secrets(body, error)  # SEC-1: before lock_key_paths, so no lock-fields answer echoes a secret key
    paths = lock_key_paths(body)
    if paths:
        raise _Refused(
            422, "lock-fields", paths=paths, detail="lock state changes only through /lock endpoints"
        )
    issues = [_issue("$", "structure", "unknown key") for k in body if k not in keys][:1]
    issues += [_issue(f"$.{k}", "structure", "required") for k in keys if k not in body]
    if issues:
        raise _Refused(422, error, issues=issues)
    return body


def _source(value: object, error: str) -> dict:
    """A source object, or PREFIX:REF parsed by msm_inventory.sources (at = now)."""
    if isinstance(value, str):
        try:
            src = sources.parse(value)
        except sources.SourceError as exc:  # the message names the rule, never the value
            raise _Refused(422, error, issues=[_issue("$.source", "source", str(exc))]) from None
    else:
        try:
            src = Source.model_validate(value).model_dump()
        except ValidationError:
            reason = "a source object {kind, ref, at} or a PREFIX:REF string"
            raise _Refused(422, error, issues=[_issue("$.source", "source", reason)]) from None
    for key in ("ref", "at"):
        try:
            v.check_text(src[key])
        except v.ValidationError as exc:
            raise _Refused(422, error, issues=[_issue(f"$.source.{key}", exc.kind, exc.reason)]) from None
    _secrets(src, error, "$.source")
    return src


def _lock_host(conn, name: str) -> tuple[int, str]:
    found = mentions.resolve(conn, name)
    if found is None:
        raise _Refused(404, "host-not-found")
    hid = found[0]
    row = conn.execute("SELECT name FROM host WHERE id = %s FOR UPDATE", (hid,)).fetchone()
    if row is None:  # REL-3: deleted between resolve and the row lock
        raise _Refused(404, "host-not-found")
    return hid, row[0]


def _host(conn, hid: int) -> dict:
    """The answer: the host as GET /v1/hosts/{name}, built from its own rows (PERF-1,
    snapshot_io.export_host)."""
    return snapshot_io.export_host(conn, hid)


def _journal(conn, hid: int, action: str, path: str, old, new, src: dict, stamp: dict) -> None:
    """One host:text event for PATH, then PERF-2: only the newest JOURNAL_KEEP events of (host, path) stay -
    older ones are deleted in the same transaction (server-side only; clients still cannot delete the kind).
    The host row is locked FOR UPDATE by the caller, so writes of one host's paths are serialized."""
    detail = {"path": path, "old": old, "new": new, "source": src, "by": stamp["ref"], "at": stamp["at"]}
    conn.execute(
        "INSERT INTO event (host_id, kind, action, detail, source) VALUES (%s, %s, %s, %s, %s)",
        (hid, EVENT_KIND, action, Jsonb(detail), src["ref"]),
    )
    conn.execute(
        "DELETE FROM event WHERE id IN (SELECT id FROM event WHERE host_id = %s AND kind = %s"
        " AND detail->>'path' = %s ORDER BY id DESC OFFSET %s)",
        (hid, EVENT_KIND, path, JOURNAL_KEEP),
    )


# ------------------------------------------------------------------------------------------- vault_row


def _writable_columns(conn, hid: int) -> set[str]:
    row = conn.execute(
        "SELECT g.vault_columns FROM host h JOIN host_group g ON g.id = h.group_id WHERE h.id = %s", (hid,)
    ).fetchone()
    columns = list(row[0] or []) or list(DEFAULT_COLUMNS)
    return {c for c in columns if c not in DERIVED_COLUMNS}


def _cell_issues(cells: dict, writable: set[str], stored: dict) -> list[dict]:
    """The issues of the sent CELLS. I14 cycle 6: a value equal to the STORED cell is a no-op and is not
    judged (imports keep the old cell rule, so a stored cell may be outside the API's allow-list)."""
    issues = []
    for col, value in cells.items():
        try:
            v.check_text(col)
        except v.ValidationError as exc:
            issues.append(_issue("$.cells", exc.kind, f"a column name: {exc.reason}"))
            continue
        path = f"$.cells.{col}"
        if value is None:
            continue  # removing a cell (a stored non-column cell included); absent = no change
        if col not in writable:
            reason = "not a writable vault column of the host's group (Host, RAM and Disk are derived)"
            issues.append(_issue(path, "reference", reason))
            continue
        if not isinstance(value, str):
            issues.append(_issue(path, "structure", "text or null"))
            continue
        if value == stored.get(col):
            continue
        try:
            v.check_api_markdown_cell(value)  # SEC-3 / I14 cycle 6: plain text and exact links only
        except v.ValidationError as exc:
            issues.append(_issue(path, exc.kind, exc.reason))
            continue
        if not value.strip() or value != value.strip():
            issues.append(_issue(path, "markdown_cell", "not blank, no leading or trailing whitespace"))
    return issues


@router.patch(
    "/hosts/{name}/vault-row",
    summary="Change vault_row cells of a host (source required; journaled)",
    description=(
        'Body: `{"cells": {<column>: text | null}, "source": <source object or PREFIX:REF>}`. A column is one'
        " of the host group's vault columns except Host, RAM and Disk; null removes a cell. Each changed cell"
        " is journaled as an event (kind host:text). Setting a value needs a server_groups artifact entry"
        " (else 422; nulls alone remove stale cells). 422 invalid-vault-row / lock-fields;"
        " 404 host-not-found."
    ),
)
def patch_vault_row(request: Request, name: str, body: dict = Body(...)):  # noqa: B008
    stamp = _stamp(request)

    def write():
        data = _body(body, ("cells", "source"), VAULT_ERROR)
        cells = data["cells"]
        if not isinstance(cells, dict) or not cells or len(cells) > MAX_CELLS:
            reason = f"an object of 1 to {MAX_CELLS} cells"
            raise _Refused(422, VAULT_ERROR, issues=[_issue("$.cells", "structure", reason)])
        src = _source(data["source"], VAULT_ERROR)
        with _db(request) as conn:
            hid, current = _lock_host(conn, name)
            entry = conn.execute(
                "SELECT sort_order FROM artifact_entry WHERE host_id = %s AND artifact = 'server_groups'",
                (hid,),
            ).fetchone()
            # I14:r2: the generator renders vault rows of server_groups entries only, so a VALUE needs the
            # entry; I14:r10: a null (removing a stale cell) does not
            if entry is None and any(value is not None for value in cells.values()):
                reason = "the host has no server_groups artifact entry, so its vault row is never rendered"
                raise _Refused(422, VAULT_ERROR, issues=[_issue("$", "reference", reason)])
            row = conn.execute("SELECT cells FROM vault_row WHERE host_id = %s FOR UPDATE", (hid,)).fetchone()
            stored = dict(row[0]) if row is not None else {}
            issues = _cell_issues(cells, _writable_columns(conn, hid), stored)
            if issues:
                raise _Refused(422, VAULT_ERROR, issues=issues)
            new, changes = dict(stored), []
            for col, value in cells.items():
                if value is None:
                    if col in new:
                        changes.append((col, new.pop(col), None))
                elif new.get(col) != value:
                    changes.append((col, new.get(col), value))
                    new[col] = value
            if changes:
                if row is None:
                    conn.execute(
                        "INSERT INTO vault_row (host_id, cells, sort_order) VALUES (%s, %s, %s)",
                        (hid, Jsonb(new), entry[0]),
                    )
                else:
                    conn.execute("UPDATE vault_row SET cells = %s WHERE host_id = %s", (Jsonb(new), hid))
                for col, old, value in changes:
                    _journal(conn, hid, CELL_ACTION, f"vault_row.cells.{col}", old, value, src, stamp)
            return _host(conn, hid)

    return _run(write)


# ------------------------------------------------------------------------------------------- comment_before


def _comment_issues(artifact: str, lines: object) -> list[dict]:
    if not isinstance(lines, list) or len(lines) > MAX_COMMENT_LINES:
        return [_issue("$.comment_before", "structure", f"a list of at most {MAX_COMMENT_LINES} lines")]
    if artifact not in COMMENTED and lines:
        return [_issue("$.comment_before", "comment", f"must be empty for the {artifact} artifact")]
    check = v.check_ssh_sudo_comment if artifact == "ssh_sudo" else v.check_comment
    issues = []
    for i, line in enumerate(lines):
        try:
            check(line)
        except v.ValidationError as exc:
            issues.append(_issue(f"$.comment_before[{i}]", exc.kind, exc.reason))
    return issues


@router.put(
    "/hosts/{name}/artifacts/{artifact}",
    summary="Replace the comment_before lines of a host's artifact entry (source required; journaled)",
    description=(
        'Body: `{"comment_before": [line, ...], "source": <source object or PREFIX:REF>}`. Lines start with'
        " '#' (single line); for ssh_config the first line names one of the entry's Host patterns"
        " (`# <pattern>`); for ssh_sudo every line is `#` or `# text` without trailing whitespace;"
        " server_groups and lock_registry take only an empty list. The change is journaled"
        " as an event (kind host:text). 422 unknown-artifact / invalid-artifact-entry / lock-fields;"
        " 404 host-not-found / artifact-entry-not-found."
    ),
)
def put_artifact_entry(request: Request, name: str, artifact: str, body: dict = Body(...)):  # noqa: B008
    stamp = _stamp(request)

    def write():
        if artifact not in ARTIFACTS:
            raise _Refused(422, "unknown-artifact", artifacts=list(ARTIFACTS))
        data = _body(body, ("comment_before", "source"), ENTRY_ERROR)
        lines = data["comment_before"]
        issues = _comment_issues(artifact, lines)
        if issues:
            raise _Refused(422, ENTRY_ERROR, issues=issues)
        src = _source(data["source"], ENTRY_ERROR)
        with _db(request) as conn:
            hid, current = _lock_host(conn, name)
            row = conn.execute(
                "SELECT names, comment_before FROM artifact_entry WHERE host_id = %s AND artifact = %s"
                " FOR UPDATE",
                (hid, artifact),
            ).fetchone()
            if row is None:
                raise _Refused(404, "artifact-entry-not-found")
            names, old = list(row[0]), list(row[1])
            if artifact == "ssh_config" and lines and not v.is_ssh_host_comment_start(lines[0], names):
                reason = "the first line must name one of the entry's Host patterns ('# <pattern> ...')"
                raise _Refused(422, ENTRY_ERROR, issues=[_issue("$.comment_before[0]", "comment", reason)])
            if lines != old:
                conn.execute(
                    "UPDATE artifact_entry SET comment_before = %s WHERE host_id = %s AND artifact = %s",
                    (lines, hid, artifact),
                )
                path = f"artifacts.{artifact}.comment_before"
                _journal(conn, hid, COMMENT_ACTION, path, old, lines, src, stamp)
            return _host(conn, hid)

    return _run(write)
