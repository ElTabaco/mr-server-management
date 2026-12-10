"""The ONLY split/rebuild of an LLM record (plan 1.6 'LLM record contract', c2-a1). Stdlib only.

A record is the TAGGED form (msm_inventory.yamltags) of one servers.yaml entry.

split(record) -> {"columns", "layout", "checklist", "events"}:
- columns   {table: {column: value}} for llm_server / hardware / os_info, via COLUMN_MAP (record path ->
            "table.column"); a value whose type does not fit the column (e.g. a str context) stays literal.
- checklist the top-level `checklist` mapping when every value is a boolean (llm_server.checklist).
- events    one row per element of every LIST under `history` (kind "llm-history", ord, at_text/action
            when they are strings or date/timestamp tags, detail {"path": "history.<key>", "item": element}).
- layout    ordered [[key, node], ...] reproducing the record exactly. A node is a nested layout (a list of
            pairs), a literal scalar or tag, {"$literal": <list>} for a literal list, {"$ref": "table.column"}
            for a mapped column, {"$ref": "llm_server.checklist"} for a checklist entry (value =
            checklist[key]) or {"$ref": "event.detail"} for a history list (value = its events in ord
            order). A str-valued history field (`failures: "none"`) stays a literal, so the str-vs-list
            shape survives.
rebuild(parts) is the exact inverse: rebuild(split(r)) == r, key order included.
Data mappings must not use the reserved keys "$ref", "$literal" or "$events" (RecordError).
"""

from __future__ import annotations

import copy

__all__ = ["CHECKLIST_REF", "COLUMN_MAP", "EVENTS_REF", "HISTORY_KIND", "RecordError", "rebuild", "split"]

COLUMN_MAP: dict[str, str] = {  # B14:g2: the record layout of the owner's server-registry (_blank_record)
    "server.operating_system": "os_info.os_name",
    "server.kernel": "os_info.kernel",
    "llm.model": "llm_server.model",
    "llm.quantization": "llm_server.quantization",
    "llm.backend": "llm_server.backend",
    "llm.context": "llm_server.context_length",
    "llm.endpoint": "llm_server.endpoint",
    "optimization.objective": "llm_server.objective",
    "state.state": "llm_server.state",
    "state.llm_active": "llm_server.llm_active",
    "state.authorized_workload": "llm_server.authorized_workload",
    "state.lock_owner": "llm_server.lock_owner",
    "state.lock_reason": "llm_server.lock_reason",
    "hardware.cpu": "hardware.cpu",
    "hardware.gpu": "hardware.gpu",
}
# state.workload_lock is a boolean there and llm_server.workload_lock is text: it stays literal in the layout
# and
# the API's lock rule reads the record itself (msm_api.routes.llm).
_INT_COLUMNS = {
    "llm_server.context_length",
    "hardware.cpu_cores",
    "hardware.cpu_threads",
    "hardware.memory_mb",
}
_BOOL_COLUMNS = {"llm_server.llm_active"}
CHECKLIST_REF = "llm_server.checklist"
EVENTS_REF = "event.detail"
HISTORY_KIND = "llm-history"
_RESERVED = ("$ref", "$literal", "$events")
_TABLES = ("llm_server", "hardware", "os_info")


class RecordError(ValueError):
    """The record cannot be split/rebuilt. Messages carry the record path, never a value."""


def _fits(column: str, value: object) -> bool:
    if column in _BOOL_COLUMNS:
        return isinstance(value, bool)
    if column in _INT_COLUMNS:
        return isinstance(value, int) and not isinstance(value, bool) and value > 0
    return isinstance(value, str)


def _is_tag(value: object) -> bool:
    return isinstance(value, dict) and "$yaml" in value


def _check_reserved(value: object, path: str) -> None:
    if isinstance(value, dict):
        for key, item in value.items():
            if key in _RESERVED:
                raise RecordError(f"{path}: the key {key!r} is reserved")
            _check_reserved(item, f"{path}.{key}")
    elif isinstance(value, list):
        for i, item in enumerate(value):
            _check_reserved(item, f"{path}[{i}]")


def _scalar_text(value: object) -> str | None:
    if isinstance(value, str):
        return value
    if _is_tag(value) and value.get("$yaml") in ("date", "timestamp"):  # type: ignore[union-attr]
        return value["v"]  # type: ignore[index]
    return None


def split(record: object) -> dict:
    if not isinstance(record, dict):
        raise RecordError("$: a record must be a mapping")
    _check_reserved(record, "$")
    record = copy.deepcopy(record)
    parts: dict = {"columns": {t: {} for t in _TABLES}, "layout": [], "checklist": {}, "events": []}

    def walk(mapping: dict, prefix: str) -> list:
        layout = []
        for key, value in mapping.items():
            path = f"{prefix}{key}"
            column = COLUMN_MAP.get(path)
            if column is not None and _fits(column, value):
                table, col = column.split(".", 1)
                parts["columns"][table][col] = value
                layout.append([key, {"$ref": column}])
            elif (
                path == "checklist"
                and isinstance(value, dict)
                and value
                and all(isinstance(x, bool) for x in value.values())
            ):
                parts["checklist"] = dict(value)
                layout.append([key, [[k, {"$ref": CHECKLIST_REF}] for k in value]])
            elif prefix == "history." and isinstance(value, list):
                for item in value:
                    event = {
                        "kind": HISTORY_KIND,
                        "ord": len(parts["events"]),
                        "detail": {"path": path, "item": item},
                    }
                    if isinstance(item, dict):
                        event["at_text"] = _scalar_text(item.get("at"))
                        event["action"] = item.get("action") if isinstance(item.get("action"), str) else None
                    parts["events"].append(event)
                layout.append([key, {"$ref": EVENTS_REF}])
            elif isinstance(value, dict) and not _is_tag(value):
                layout.append([key, walk(value, f"{path}.")])
            elif isinstance(value, list):
                layout.append([key, {"$literal": value}])
            else:
                layout.append([key, value])
        return layout

    parts["layout"] = walk(record, "")
    return parts


def rebuild(parts: dict) -> dict:
    columns = parts.get("columns") or {}
    checklist = parts.get("checklist") or {}
    events = sorted(parts.get("events") or [], key=lambda e: e.get("ord", 0))
    known = set(COLUMN_MAP.values())

    def node_value(key: str, node: object, path: str) -> object:
        if isinstance(node, list):
            return build(node, f"{path}.")
        if isinstance(node, dict) and "$literal" in node:
            return copy.deepcopy(node["$literal"])
        if isinstance(node, dict) and "$ref" in node:
            ref = node["$ref"]
            if ref == CHECKLIST_REF:
                if key not in checklist:
                    raise RecordError(f"{path}: missing checklist entry")
                return checklist[key]
            if ref == EVENTS_REF:
                return [copy.deepcopy(e["detail"]["item"]) for e in events if e["detail"].get("path") == path]
            if ref not in known:
                raise RecordError(f"{path}: unknown $ref")
            table, col = ref.split(".", 1)
            if col not in (columns.get(table) or {}):
                raise RecordError(f"{path}: column {ref} has no value")
            return columns[table][col]
        return copy.deepcopy(node)

    def build(layout: list, prefix: str) -> dict:
        out = {}
        for key, node in layout:
            out[key] = node_value(key, node, f"{prefix}{key}")
        return out

    return build(parts.get("layout") or [], "")
