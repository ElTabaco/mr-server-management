"""Population commands (plan 1.9, A2, s3, c2-e5; T38):

    survey-ingest HOST FILE [--dry-run] [--prefer survey]
    extract-notes --vault F [--skills DIR] --out proposals.json
    ingest proposals.json [--dry-run] [--select ID ...]

survey-ingest: FILE = msm-survey/1 lines of HOST (survey/host-survey.sh, survey/adb-survey.sh). Facts are
compared
with the stored host (GET /v1/hosts/HOST): absent -> written with the source `survey:<host>@<at>`; equal ->
nothing; different -> a CONFLICT, printed with the stored value's source kind and never overwritten unless
`--prefer survey` (then written and re-stamped). hardware / os / storage go to PUT /v1/hosts/HOST/facts,
interfaces to PATCH /v1/hosts/HOST. Exit 0, or 1 while a conflict stays open (the gap report lists it too).
--dry-run prints the plan and writes nothing.

extract-notes: the structured parts of the vault file (and of <skills>/<skill>/references/*.md) ->
msm-proposals/1 (msm_inventory.ingest.notes), written to --out (0600). Free prose is the agent's part
(docs/population.md). Nothing is sent.

ingest: every proposal (or the --select ids) is checked first - value single-line text without a secret shape,
source a valid notes/survey/owner source, field a known fact; one rejected proposal -> `rejected <id>:
<reason>`
(never the value), exit 1, NOTHING written. The plan is printed; --dry-run stops there. Then per host: host
facts and attributes.<k> by PATCH (attributes merged), hardware.* / os.* by PUT .../facts, interface.mac on
the primary interface, doc_link by POST /v1/doc-links (kind vault|skill). Each value carries its proposal's
source. Every write ends with the regeneration (regen.after_write).

Read-modify-write (B12-F1 (4)): survey-ingest and ingest read the host, then write; a concurrent writer
between
the two is not detected (the API has no host revision) - run population steps one at a time
(docs/population.md).
"""

from __future__ import annotations

import json
import os
import urllib.parse

from msm_inventory import atomic, regen, secret_guard, sources, validate
from msm_inventory import client as api_client
from msm_inventory.ingest import notes, survey

__all__ = ["register"]

EXIT_OK, EXIT_ERROR, EXIT_USAGE = 0, 1, 2
INT_FACTS = ("hardware.cpu_cores", "hardware.memory_mb")


def register(subparsers) -> None:
    p = subparsers.add_parser("survey-ingest", help="ingest msm-survey/1 lines of one host (survey: sources)")
    p.add_argument("host")
    p.add_argument("file")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--prefer", choices=("survey",), help="overwrite conflicting values with the survey's")
    p.set_defaults(func=cmd_survey_ingest)
    p = subparsers.add_parser("extract-notes", help="structured notes -> msm-proposals/1 (nothing is sent)")
    p.add_argument("--vault", required=True)
    p.add_argument("--skills")
    p.add_argument("--out", required=True)
    p.set_defaults(func=cmd_extract_notes)
    p = subparsers.add_parser("ingest", help="write reviewed msm-proposals/1 with their sources")
    p.add_argument("file")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--select", nargs="+", metavar="ID")
    p.set_defaults(func=cmd_ingest)


def _q(name: str) -> str:
    return urllib.parse.quote(name, safe="")


def _read(path: str) -> str:
    with open(path, encoding="utf-8") as fh:
        return fh.read()


def _api(ctx, fn) -> int:
    try:
        return fn()
    except api_client.ApiError as exc:
        if exc.status == 404:
            return ctx.fail("host not found")
        return ctx.fail(f"API {exc.status} {exc.error}".strip())


# ---------------------------------------------------------------- survey-ingest


def cmd_survey_ingest(ctx, args) -> int:
    try:
        parsed = survey.parse(_read(args.file), args.host)
    except (OSError, UnicodeDecodeError) as exc:
        return ctx.fail(f"survey file cannot be read ({type(exc).__name__})", EXIT_USAGE)
    except survey.SurveyError as exc:
        return ctx.fail(f"survey refused: {exc}", EXIT_USAGE)
    source = sources.parse(parsed.ref, at=parsed.at)

    def go() -> int:
        host = ctx.client().get(f"/hosts/{_q(args.host)}")
        plan = survey.plan(host, parsed.facts, source, args.prefer == "survey")
        for path, old, new in plan.changes:
            ctx.print(
                f"set {path} = {json.dumps(new)}" + ("" if old is None else f" (was {json.dumps(old)})")
            )
        for path, old, kind, new in plan.conflicts:
            ctx.print(
                f"conflict {path}: stored {json.dumps(old)} ({kind or 'no source'}), survey {json.dumps(new)}"
            )
        if parsed.ignored or parsed.other:
            other = ", ".join(f"{k}={n}" for k, n in sorted(parsed.other.items()))
            ctx.print(f"not ingested: {parsed.ignored} non-survey line(s)" + (f"; {other}" if other else ""))
        if args.dry_run:
            ctx.print("dry-run: nothing written")
            return EXIT_ERROR if plan.conflicts else EXIT_OK
        name = host["name"]
        if plan.body["facts"]:
            ctx.client().request("PUT", f"/hosts/{_q(name)}/facts", plan.body["facts"])
        if plan.body["interfaces"] is not None:
            ctx.client().request("PATCH", f"/hosts/{_q(name)}", {"interfaces": plan.body["interfaces"]})
        ctx.print(f"survey-ingest {name}: {len(plan.changes)} written, {len(plan.conflicts)} conflict(s)")
        code = regen.after_write(ctx) if plan.changes else EXIT_OK
        return EXIT_ERROR if plan.conflicts or code else EXIT_OK

    return _api(ctx, go)


# ---------------------------------------------------------------- extract-notes


def cmd_extract_notes(ctx, args) -> int:
    try:
        text = _read(args.vault)
    except (OSError, UnicodeDecodeError) as exc:
        return ctx.fail(f"vault file cannot be read ({type(exc).__name__})", EXIT_USAGE)
    rel = os.path.join(
        os.path.basename(os.path.dirname(os.path.abspath(args.vault))), os.path.basename(args.vault)
    )
    doc = notes.extract(text, rel)
    if args.skills:
        extra = notes.extract_skills(args.skills, notes.known_hosts(text))
        for item in extra:
            item["id"] = f"n{len(doc['proposals']) + 1}"
            doc["proposals"].append(item)
    body = json.dumps(doc, ensure_ascii=False, indent=1) + "\n"
    out_dir = os.path.dirname(os.path.abspath(args.out))
    atomic.write(
        os.path.abspath(args.out), body, state_dir=out_dir, artifact="proposals", backup=False, new_mode=0o600
    )
    ctx.print(f"extract-notes: {len(doc['proposals'])} proposal(s) -> {args.out}")
    return EXIT_OK


# ---------------------------------------------------------------- ingest


def _problem(item: dict) -> str | None:
    """None when the proposal may be written; else the reason (never the value)."""
    if not isinstance(item, dict) or not all(isinstance(item.get(k), str) for k in ("id", "host", "field")):
        return "id, host and field must be text"
    value, fld = item.get("value"), item["field"]
    if not isinstance(value, str):
        return "the value must be text"
    try:
        validate.check_text(value)
    except validate.ValidationError as exc:
        return f"value {exc.reason}"
    if secret_guard.is_secret_value(value):
        return "the value looks like a secret"
    try:
        src = sources.parse(item.get("source"))
    except sources.SourceError as exc:
        return f"source: {exc}"
    if src["kind"] not in ("notes", "survey", "owner"):
        return "the source must be a notes, survey or owner source"
    known = (*sources.HOST_FACTS, "interface.mac", "doc_link", *notes.KEY_MAP.values())
    if fld not in known and not (fld.startswith("attributes.") and len(fld) > len("attributes.")):
        return "unknown field"
    if fld in INT_FACTS and not value.strip().isdigit():
        return "the value must be a whole number"
    return None


def _write_host(ctx, host: str, items: list[dict]) -> None:  # noqa: C901 - one branch per field family
    path = f"/hosts/{_q(host)}"
    current = ctx.client().get(path)
    patch: dict = {"sources": {}}
    facts: dict = {}
    for item in items:
        fld, value, src = item["field"], item["value"], sources.parse(item["source"])
        if fld in sources.HOST_FACTS:
            patch[fld] = value
            patch["sources"][fld] = src
        elif fld.startswith("attributes."):
            key = fld.split(".", 1)[1]
            patch.setdefault("attributes", dict(current.get("attributes") or {}))[key] = value
            patch["sources"][fld] = src
        elif fld.startswith(("hardware.", "os.")):
            part, col = fld.split(".", 1)
            entry = facts.setdefault(part, {"sources": {}})
            entry[col] = int(value) if fld in INT_FACTS else value
            entry["sources"][col] = src
        elif fld == "interface.mac":
            nics = patch.setdefault("interfaces", [dict(n) for n in current.get("interfaces") or []])
            nic = next((n for n in nics if n.get("is_primary")), nics[0] if nics else None)
            if nic is None:
                nic = {"is_primary": True}
                nics.append(nic)
            nic["mac"] = value
            nic.setdefault("sources", {})["mac"] = src
        elif fld == "doc_link":
            kind = "skill" if item["source"].startswith("skill:") else "vault"
            ctx.client().request("POST", "/doc-links", {"host": host, "kind": kind, "target": value})
    if len(patch) > 1:
        ctx.client().request("PATCH", path, patch)
    if facts:
        ctx.client().request("PUT", f"{path}/facts", facts)


def cmd_ingest(ctx, args) -> int:
    try:
        doc = json.loads(_read(args.file))
    except (OSError, UnicodeDecodeError, ValueError) as exc:
        return ctx.fail(f"proposals file cannot be read ({type(exc).__name__})", EXIT_USAGE)
    if (
        not isinstance(doc, dict)
        or doc.get("format") != notes.FORMAT
        or not isinstance(doc.get("proposals"), list)
    ):
        return ctx.fail(f"not an {notes.FORMAT} document", EXIT_USAGE)
    items = doc["proposals"]
    if args.select:
        items = [p for p in items if isinstance(p, dict) and p.get("id") in set(args.select)]
    rejected = [(p.get("id") if isinstance(p, dict) else "?", _problem(p)) for p in items]
    rejected = [(pid, why) for pid, why in rejected if why]
    for pid, why in rejected:
        ctx.print(f"rejected {pid}: {why}")
    if rejected:
        return ctx.fail(f"ingest: {len(rejected)} proposal(s) rejected; nothing written")
    for p in items:
        ctx.print(f"{p['id']} {p['host']} {p['field']} = {json.dumps(p['value'])} ({p['source']})")
    if args.dry_run:
        ctx.print(f"dry-run: {len(items)} proposal(s), nothing written")
        return EXIT_OK

    def go() -> int:
        by_host: dict[str, list[dict]] = {}
        for p in items:
            by_host.setdefault(p["host"], []).append(p)
        for host, group in by_host.items():
            _write_host(ctx, host, group)
        ctx.print(f"ingest: {len(items)} proposal(s) written")
        return regen.after_write(ctx) or EXIT_OK

    return _api(ctx, go)
