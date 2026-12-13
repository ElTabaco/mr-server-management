"""Write commands (plan 1.8, 1.9, A1; T31): create, set, service add|set|delete, import --initial, diff.

    create HOST --file doc.json                       POST /v1/hosts (the msm-snapshot/2 host wire form)
    set HOST [key=value ...] [--file doc.json] --source KIND:REF
                                                      PATCH /v1/hosts/HOST; every given key gets the source
    set HOST vault_row.cells.<Column>=TEXT ... --source KIND:REF
                                                      PATCH /v1/hosts/HOST/vault-row (TEXT as written;
                                                      `null` removes the cell)
    set HOST artifacts.<artifact>.comment_before=LINE|JSON-LIST|[] --source KIND:REF
                                                      PUT /v1/hosts/HOST/artifacts/<artifact> (issue #14)
    service add NAME [key=value ...] [--file F] [--source KIND:REF]      POST /v1/services
    service set NAME [key=value ...] [--file F] --source KIND:REF        PUT /v1/services/NAME (merged)
    service delete NAME                               DELETE /v1/services/NAME
    import --initial --from-files KEY=PATH... [--dry-run --out snap.json] [--replace] [--import-at UTC]
    diff --from-files KEY=PATH...                     exit 1 + one `path change` line per drift

key=value: KEY is a top-level field or `attributes.<k>`; VALUE is JSON when it parses as a JSON scalar
(8080, true, null), else the text as written (quote it, '"007"', to force a string).
vault_row.cells / artifacts.<artifact>.comment_before keys (issue #14) are generated-file text: a cell VALUE
is always text (`null` removes the cell); a comment VALUE is one line, a JSON list of lines, or `[]` to clear.
They go to their own endpoints, so one `set` writes host fields, the vault cells or ONE artifact's comment
lines - never a mix (exit 2), and every write stays one transaction.
--source PREFIX:REF follows msm_inventory.sources (vault:/skill:/notes: -> notes, survey:, import:, owner:,
api:, derived:); the whole argument is the ref, `at` = now (UTC); it is attached to every given fact value
(c2-e5); `set` and `service set` refuse to run without it (exit 2).
--from-files: KEY is one of the config path keys (ssh_config, ssh_sudo, lock_dir, llm_registry,
server_groups); a key not given comes from the config `paths`; all five are needed (lock_dir holds
registry.yaml and audit.log). The files are parsed and built locally (msm_inventory.builder); import sends the
snapshot to POST /v1/import/initial[?replace=true], --dry-run only prints the build report (conflicts,
ambiguous names, orphans) and writes the snapshot to --out (atomic, never a live path). diff sends it to
POST /v1/import/diff; provenance paths (`.sources`) are not file content and are not reported.
Exit codes: 0 ok, 1 error / drift / API 4xx, 2 usage, 3 refused (API 403/409), 4 offline.
Every successful API write calls regen.after_write(ctx) once (T32: generate all --live under
allow_live_write; its non-zero exit code becomes the command's); dry-run and diff write nothing.
"""

from __future__ import annotations

import datetime as dt
import json
import os
import re
import urllib.parse

from msm_inventory import atomic, builder, config, regen, sources
from msm_inventory import client as api_client
from msm_inventory.parsers import (
    ParseError,
    llm_registry,
    lock_audit,
    lock_registry,
    server_groups,
    ssh_config,
    ssh_sudo,
)

__all__ = ["register"]

UTC_RE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z")
EXIT_OK, EXIT_ERROR, EXIT_USAGE, EXIT_REFUSED = 0, 1, 2, 3


class _Usage(Exception):
    pass


def register(subparsers) -> None:
    p = subparsers.add_parser("create", help="create a host from a JSON document")
    p.add_argument("host")
    p.add_argument("--file", required=True, help="host document (msm-snapshot/2 host wire form, no name)")
    p.set_defaults(func=cmd_create)

    p = subparsers.add_parser("set", help="change fields of a host (every value needs a source)")
    p.add_argument("host")
    p.add_argument("pairs", nargs="*", metavar="key=value")
    p.add_argument("--file", help="JSON object of fields")
    p.add_argument("--source", required=True, metavar="KIND:REF")
    p.set_defaults(func=cmd_set)

    p = subparsers.add_parser("service", help="add, change or delete a service")
    sub = p.add_subparsers(dest="action", required=True)
    for action, needs_source in (("add", False), ("set", True)):
        q = sub.add_parser(action)
        q.add_argument("name")
        q.add_argument("pairs", nargs="*", metavar="key=value")
        q.add_argument("--file", help="JSON object of fields")
        q.add_argument("--source", required=needs_source, metavar="KIND:REF")
        q.set_defaults(func=cmd_service)
    q = sub.add_parser("delete")
    q.add_argument("name")
    q.set_defaults(func=cmd_service)

    p = subparsers.add_parser("import", help="one-time initial import of the 5 source files")
    p.add_argument("--initial", action="store_true", required=True)
    p.add_argument("--from-files", nargs="*", default=[], metavar="KEY=PATH")
    p.add_argument("--dry-run", action="store_true", help="build and report only; nothing is written")
    p.add_argument("--out", help="with --dry-run: write the built snapshot here")
    p.add_argument("--replace", action="store_true", help="replace the inventory (before the switch only)")
    p.add_argument("--import-at", help="provenance time of the import (UTC, default now)")
    p.set_defaults(func=cmd_import)

    p = subparsers.add_parser("diff", help="drift between the database and the 5 source files (exit 1)")
    p.add_argument("--from-files", nargs="*", default=[], metavar="KEY=PATH")
    p.set_defaults(func=cmd_diff)


# ---------------------------------------------------------------- helpers


def _now() -> str:
    return dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def _source(text: str) -> dict:
    try:
        return sources.parse(text)  # T36: the source string schema
    except sources.SourceError as exc:
        raise _Usage(f"--source: {exc}") from None


def _scalar(text: str) -> object:
    try:
        value = json.loads(text)
    except ValueError:
        return text
    return value if value is None or isinstance(value, bool | int | float | str) else text


def _twice(key: str) -> _Usage:
    return _Usage(f"the key {key!r} is given twice")


def _once(pairs: list[str], given: tuple[str, ...] = ()) -> None:
    """REL-4 (issue #14): a key given twice - as two pairs, or (I14:r12) as a pair and in GIVEN (the --file
    keys) - is a usage error naming the key, never last-wins. `attributes` overlaps every `attributes.<k>`."""
    seen = set(given)
    for pair in pairs:
        key, sep, _value = pair.partition("=")
        if not sep:
            continue
        overlap = key == "attributes" and any(k.startswith("attributes.") for k in seen)
        if key in seen or overlap or (key.startswith("attributes.") and "attributes" in seen):
            raise _twice(key)
        seen.add(key)


def _file_keys(doc: dict) -> tuple[str, ...]:
    """The keys a --file document sets, as key=value pairs name them (attributes.<k> for its attributes)."""
    keys = [k for k in doc if k != "attributes" or not isinstance(doc[k], dict)]
    if isinstance(doc.get("attributes"), dict):
        keys += [f"attributes.{k}" for k in doc["attributes"]]
    return tuple(keys)


def _fields(pairs: list[str], file: str | None) -> dict:
    out: dict = {}
    if file:
        try:
            with open(file, encoding="utf-8") as fh:
                doc = json.load(fh)
        except (OSError, ValueError) as exc:
            raise _Usage(f"--file: cannot read a JSON document ({type(exc).__name__})") from None
        if not isinstance(doc, dict):
            raise _Usage("--file must hold a JSON object")
        out.update(doc)
    _once(pairs, _file_keys(out))
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if not sep or not key:
            raise _Usage("arguments must be key=value")
        if key.startswith("attributes."):
            out.setdefault("attributes", {})[key.split(".", 1)[1]] = _scalar(value)
        else:
            out[key] = _scalar(value)
    if not out:
        raise _Usage("nothing to write (give key=value or --file)")
    return out


def _source_keys(fields: dict, facts: tuple) -> list[str]:
    """The given keys that carry provenance (sources.fact_keys)."""
    return sources.fact_keys(fields, facts)


def _api_error(ctx, exc: api_client.ApiError) -> int:
    code = EXIT_REFUSED if exc.status in (403, 409) else EXIT_ERROR
    return ctx.fail(f"API {exc.status} {exc.error}".strip(), code)


def _written(ctx, message: str) -> int:
    """The write succeeded: report it, then regenerate (T32). A refused regeneration fails the command (exit
    1; the DB holds the change, `inventory generate all --live` or the next sync retries)."""
    ctx.print(message)
    return regen.after_write(ctx) or EXIT_OK


def _write(ctx, func):
    try:
        return func()
    except _Usage as exc:
        return ctx.fail(str(exc), EXIT_USAGE)
    except api_client.ApiError as exc:
        return _api_error(ctx, exc)


# ---------------------------------------------------------------- create / set / service


def cmd_create(ctx, args) -> int:
    def go():
        body = {**_fields([], args.file), "name": args.host}
        ctx.client().request("POST", "/hosts", body)
        return _written(ctx, f"created {args.host}")

    return _write(ctx, go)


VAULT_CELL_PREFIX = "vault_row.cells."
ARTIFACT_COMMENT_RE = re.compile(r"artifacts\.([a-z_]{1,32})\.comment_before")


def _comment_lines(value: str) -> list:
    if value.startswith("["):
        try:
            lines = json.loads(value)
        except ValueError:
            raise _Usage("a comment_before value is one line or a JSON list of lines") from None
        if not isinstance(lines, list) or not all(isinstance(x, str) for x in lines):
            raise _Usage("a comment_before value is one line or a JSON list of lines")
        return lines
    if not value:  # REL-4: an empty value (an unset shell variable) never clears the comment silently
        raise _Usage("an empty comment_before value: give one line, a JSON list of lines, or [] to clear")
    return [value]


def _text_pairs(pairs: list[str]) -> tuple[list[str], dict, dict]:
    """Issue #14: split PAIRS into host-field pairs, vault cells {column: text | None} and artifact comments
    {artifact: [lines]}; a malformed vault_row / artifacts key is a usage error."""
    _once(pairs)
    rest, cells, comments = [], {}, {}
    for pair in pairs:
        key, sep, value = pair.partition("=")
        if sep and key.startswith("vault_row"):
            column = key[len(VAULT_CELL_PREFIX) :] if key.startswith(VAULT_CELL_PREFIX) else ""
            if not column:
                raise _Usage("vault_row keys are vault_row.cells.<column>")
            cells[column] = None if value == "null" else value
        elif sep and key.startswith("artifacts"):
            m = ARTIFACT_COMMENT_RE.fullmatch(key)
            if not m:
                raise _Usage("artifact keys are artifacts.<artifact>.comment_before")
            comments[m.group(1)] = _comment_lines(value)
        else:
            rest.append(pair)
    return rest, cells, comments


def _set_texts(ctx, host: str, src: dict, cells: dict, comments: dict) -> int:
    path = f"/hosts/{urllib.parse.quote(host, safe='')}"
    if cells:
        ctx.client().request("PATCH", f"{path}/vault-row", {"cells": cells, "source": src})
        return _written(ctx, f"updated {host}: {', '.join(VAULT_CELL_PREFIX + c for c in cells)}")
    [(artifact, lines)] = comments.items()
    body = {"comment_before": lines, "source": src}
    ctx.client().request("PUT", f"{path}/artifacts/{urllib.parse.quote(artifact, safe='')}", body)
    return _written(ctx, f"updated {host}: artifacts.{artifact}.comment_before")


def cmd_set(ctx, args) -> int:
    def go():
        src = _source(args.source)
        pairs, cells, comments = _text_pairs(args.pairs)
        if (bool(pairs or args.file) + bool(cells) + len(comments)) > 1:
            raise _Usage(
                "set host fields, vault_row.cells.* and one artifacts.<artifact>.comment_before"
                " in separate calls"
            )
        if cells or comments:
            return _set_texts(ctx, args.host, src, cells, comments)
        fields = _fields(pairs, args.file)
        keys = _source_keys(fields, sources.HOST_FACTS)
        path = f"/hosts/{urllib.parse.quote(args.host, safe='')}"
        if "attributes" in fields:  # PATCH replaces a top-level field: merge the attribute keys
            current = ctx.client().get(path)
            merged = {**(current.get("attributes") or {}), **fields["attributes"]}
            fields["attributes"] = {k: v for k, v in merged.items() if v is not None}  # B12-F1: null removes
            keys = [k for k in keys if not k.startswith("attributes.") or k[11:] in fields["attributes"]]
        fields["sources"] = {k: src for k in keys}
        ctx.client().request("PATCH", path, fields)
        return _written(ctx, f"updated {args.host}: {', '.join(k for k in fields if k != 'sources')}")

    return _write(ctx, go)


def cmd_service(ctx, args) -> int:
    def go():
        path = f"/services/{urllib.parse.quote(args.name, safe='')}"
        if args.action == "delete":
            ctx.client().request("DELETE", path)
            return _written(ctx, f"deleted service {args.name}")
        src = _source(args.source) if args.source else None
        fields = _fields(args.pairs, args.file)
        keys = _source_keys(fields, sources.SERVICE_FACTS)
        if args.action == "add":
            body = {**fields, "name": args.name}
            if src:
                body["sources"] = {k: src for k in keys}
            ctx.client().request("POST", "/services", body)
            return _written(ctx, f"added service {args.name}")
        current = ctx.client().get(path)
        body = {k: v for k, v in current.items() if k not in ("name", "sources")}
        if "attributes" in fields:
            merged = {**(body.get("attributes") or {}), **fields["attributes"]}
            fields["attributes"] = {k: v for k, v in merged.items() if v is not None}  # B12-F1: null removes
        body.update(fields)
        merged_src = {**(current.get("sources") or {}), **{k: src for k in keys}}
        attrs = body.get("attributes") or {}
        body["sources"] = {  # B12-F1: never a source for a cleared value (the API refuses it)
            k: s
            for k, s in merged_src.items()
            if (k[11:] in attrs if k.startswith("attributes.") else body.get(k) is not None)
        }
        ctx.client().request("PUT", path, body)
        return _written(ctx, f"updated service {args.name}: {', '.join(fields)}")

    return _write(ctx, go)


# ---------------------------------------------------------------- import / diff

PARSERS = {
    "ssh_config": ssh_config.parse,
    "ssh_sudo": ssh_sudo.parse,
    "llm_registry": llm_registry.parse,
    "server_groups": server_groups.parse,
}


def _paths(ctx, given: list[str]) -> dict:
    paths = dict(ctx.config.paths)
    for item in given:
        key, sep, value = item.partition("=")
        if not sep or key not in config.PATH_KEYS or not value:
            raise _Usage(f"--from-files takes KEY=PATH with KEY one of {', '.join(config.PATH_KEYS)}")
        paths[key] = os.path.abspath(value)
    missing = [k for k in config.PATH_KEYS if k not in paths]
    if missing:
        raise _Usage(f"--from-files: missing {', '.join(missing)} (argument or config paths)")
    return paths


def _read(path: str, what: str) -> str:
    try:
        with open(path, encoding="utf-8") as fh:
            return fh.read()
    except (OSError, UnicodeDecodeError) as exc:
        raise builder.BuildError(f"{what}: cannot read ({type(exc).__name__})") from None


def _build(ctx, args) -> tuple[dict, builder.Report]:
    paths = _paths(ctx, args.from_files)
    at = getattr(args, "import_at", None) or _now()
    if not UTC_RE.fullmatch(at):
        raise _Usage("--import-at must be YYYY-MM-DDTHH:MM:SSZ")
    texts = {key: (paths[key], key) for key in PARSERS}
    texts["lock_registry"] = (os.path.join(paths["lock_dir"], "registry.yaml"), "lock_dir/registry.yaml")
    texts["lock_audit"] = (os.path.join(paths["lock_dir"], "audit.log"), "lock_dir/audit.log")
    parse = {**PARSERS, "lock_registry": lock_registry.parse, "lock_audit": lock_audit.parse}
    parsed: dict = {}
    for key, (path, what) in texts.items():
        try:
            parsed[key] = parse[key](_read(path, what))
        except ParseError as exc:
            raise builder.BuildError(f"{what}: does not parse (line {exc.line_no})") from None
    return builder.build(builder.Sources(**parsed, import_at=at))


def _report(ctx, report: builder.Report) -> None:
    ctx.print(f"conflicts: {len(report.conflicts)}")
    for c in report.conflicts:
        ctx.print(f"  conflict {c.field}")
    for name in ("ambiguous", "orphan_audit_hosts", "orphan_sudo_entries"):
        items = getattr(report, name, None) or []
        if items:
            ctx.print(f"{name}: {len(items)}")


def cmd_import(ctx, args) -> int:
    def go():
        if args.out and not args.dry_run:
            raise _Usage("--out needs --dry-run")
        if args.dry_run and args.replace:
            raise _Usage("--dry-run and --replace exclude each other")
        try:
            doc, report = _build(ctx, args)
        except builder.BuildError as exc:
            return ctx.fail(f"build: {exc}")
        _report(ctx, report)
        if args.dry_run:
            if args.out:
                text = json.dumps(doc, indent=1, ensure_ascii=False) + "\n"
                atomic.write(
                    args.out, text, state_dir=ctx.config.state_dir, artifact="snapshot", backup=False
                )
                ctx.print(f"snapshot written: {len(doc['hosts'])} hosts")
            return EXIT_OK
        query = {"replace": "true"} if args.replace else None
        answer = ctx.client().request("POST", "/import/initial", doc, query=query)
        counts = (answer or {}).get("imported") or {}
        return _written(ctx, "imported " + " ".join(f"{k}={v}" for k, v in sorted(counts.items())))

    return _write(ctx, go)


_FREE_KEYS = frozenset({"attributes", "extra", "fields", "detail", "details"})


def provenance_path(path: str) -> bool:
    """B12:w1: True when PATH points into a provenance `sources` map. Bracketed identities ([name], [0]) are
    removed first, so a name, attribute key or service containing 'sources' is never mistaken for it; a key
    `sources` inside a free-form map (attributes, extra, ...) is data, not provenance."""
    segs = re.sub(r"\[[^\]]*\]", "", path).split(".")
    return any(seg == "sources" and segs[i - 1] not in _FREE_KEYS for i, seg in enumerate(segs) if i > 0)


def cmd_diff(ctx, args) -> int:
    def go():
        try:
            doc, _report_ = _build(ctx, args)
        except builder.BuildError as exc:
            return ctx.fail(f"build: {exc}")
        answer = ctx.client().request("POST", "/import/diff", doc)
        drift = answer.get("drift") if isinstance(answer, dict) else None
        if not isinstance(drift, list) or not all(
            isinstance(d, dict) and isinstance(d.get("path"), str) and isinstance(d.get("change"), str)
            for d in drift
        ):
            return ctx.fail("diff: the API answer has no drift list")
        drift = [d for d in drift if not provenance_path(d["path"])]
        for d in drift:
            ctx.print(f"{d['path']} {d['change']}")
        return EXIT_ERROR if drift else EXIT_OK

    return _write(ctx, go)
