"""servers.yaml generator (plan 0 fact 5, 1.5, 1.6 'LLM record contract', A1, e2, e8, c2-a1; T29A).

render_llm_registry(snapshot) -> text, exactly like server-registry.py writes the file:

    <llm_registry.header slot lines>\n          (comment lines only; none -> nothing)
    yaml.safe_dump({"servers": {record_name: record}}, sort_keys=False, default_flow_style=False, width=100)

Records: every host with an `llm` entry, ordered by (sort_order, record_name). A record is rebuilt ONLY
through llm_record.rebuild from the snapshot parts (llm columns, the host's hardware / os values, its
llm-history events, layout, checklist) and turned into YAML types by yamltags.to_native (so a date tag renders
as an unquoted date).
Before rendering (any refusal -> RenderError, message without a value): record_name follows the name rule; the
header slot holds comment lines only; every mapping key and string leaf of the record is single-line text
(validate.check_text for keys, validate.check_note - cap 16384, B11-D1 - for string leaves); secret_guard
finds nothing; tags are well formed. After rendering the text is re-parsed
with parsers/llm_registry (safe_load -> to_tagged): header, record names, order and every record must equal
the input. write_llm_registry(target, snapshot, state_dir=..., live=False) -> atomic.write ('written' |
'unchanged'). PyYAML is imported lazily by the parser (YamlUnavailable names requirements/cli-yaml.txt).
"""

from __future__ import annotations

import os

from msm_inventory import atomic, llm_record, secret_guard, yamltags
from msm_inventory import validate as v
from msm_inventory.generators import RenderError
from msm_inventory.parsers import llm_registry as parser
from msm_inventory.parsers.errors import ParseError

__all__ = ["render_llm_registry", "write_llm_registry"]

LLM_COLS = (
    "model",
    "quantization",
    "backend",
    "context_length",
    "endpoint",
    "objective",
    "state",
    "llm_active",
    "workload_lock",
    "authorized_workload",
    "lock_owner",
    "lock_reason",
)
FACT_TABLES = {
    "hardware": (
        "hardware",
        ("vendor", "model", "cpu", "cpu_cores", "cpu_threads", "memory_mb", "gpu", "arch"),
    ),
    "os_info": ("os", ("os_name", "os_version", "kernel", "arch")),
}
DUMP_ARGS = {"sort_keys": False, "default_flow_style": False, "width": 100}  # server-registry.py _save()


def _header(snapshot: dict) -> list[str]:
    for t in snapshot.get("artifact_texts") or []:
        if (t.get("artifact"), t.get("slot")) == ("llm_registry", "header"):
            lines = t["body"].split("\n") if t.get("body") else []
            try:
                v.check_artifact_text("llm_registry", "header", lines)
            except v.ValidationError as exc:
                raise RenderError(f"llm_registry.header: {exc.reason}") from None
            return lines
    return []


def _parts(host: dict) -> dict:
    llm = host["llm"]
    columns = {"llm_server": {c: llm[c] for c in LLM_COLS if llm.get(c) is not None}}
    for table, (key, cols) in FACT_TABLES.items():
        facts = host.get(key) or {}
        columns[table] = {c: facts[c] for c in cols if facts.get(c) is not None}
    events = [e for e in host.get("events") or [] if e.get("kind") == llm_record.HISTORY_KIND]
    return {
        "columns": columns,
        "layout": llm.get("layout") or [],
        "checklist": llm.get("checklist") or {},
        "events": events,
    }


def _check_strings(value: object, path: str) -> None:
    if isinstance(value, str):
        try:
            v.check_note(value)  # B11-D1: string leaves are notes (16384); keys keep the text cap
        except v.ValidationError as exc:
            raise RenderError(f"{path}: {exc.reason}") from None
    elif isinstance(value, dict):
        for key, item in value.items():
            try:
                v.check_text(key)
            except v.ValidationError as exc:
                raise RenderError(f"{path}: a key {exc.reason}") from None
            _check_strings(item, f"{path}.{key}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _check_strings(item, f"{path}[{i}]")


def _records(snapshot: dict) -> list[tuple[str, dict]]:
    hosts = [h for h in snapshot.get("hosts") or [] if h.get("llm")]
    hosts.sort(key=lambda h: (h["llm"].get("sort_order") or 0, str(h["llm"].get("record_name"))))
    out = []
    for i, host in enumerate(hosts):
        name = host["llm"].get("record_name")
        try:
            v.check_record_name(name)
        except v.ValidationError as exc:
            raise RenderError(f"llm record {i}: record_name {exc.reason}") from None
        try:
            record = llm_record.rebuild(_parts(host))
            yamltags.to_native(record)
        except (llm_record.RecordError, yamltags.TagError, KeyError, TypeError, ValueError) as exc:
            if isinstance(exc, llm_record.RecordError | yamltags.TagError):
                # B11:g4: the error text carries record keys that _check_strings has not seen yet
                raise RenderError(
                    f"llm record {name}: invalid record layout ({type(exc).__name__})"
                ) from None
            raise RenderError(f"llm record {name}: malformed parts") from None
        _check_strings(record, f"llm record {name}")
        try:
            secret_guard.check(record, f"llm record {name}")
        except secret_guard.SecretRejected:
            raise RenderError(f"llm record {name}: secret-shaped value") from None
        out.append((name, record))
    return out


def render_llm_registry(snapshot: dict) -> str:
    header, records = _header(snapshot), _records(snapshot)
    yaml = parser._yaml()  # noqa: SLF001 - the one lazy PyYAML import (YamlUnavailable)
    doc = {parser.ROOT_KEY: {name: yamltags.to_native(record) for name, record in records}}
    body = yaml.safe_dump(doc, **DUMP_ARGS)
    text = "\n".join(header) + "\n" + body if header else body
    try:
        reg = parser.parse(text)
    except ParseError as exc:
        raise RenderError(f"output does not re-parse (line {exc.line_no})") from None
    if reg.header != header or [(r.record_name, r.record) for r in reg.records] != records:
        raise RenderError("output re-parses to a different structure")
    return text


def write_llm_registry(
    target: str | os.PathLike, snapshot: dict, *, state_dir: str | os.PathLike | None, live: bool = False
) -> str:
    """Render, re-parse, then atomic write. 'written' | 'unchanged'."""
    text = render_llm_registry(snapshot)
    return atomic.write(target, text, state_dir=state_dir, artifact="llm_registry", live=live)
