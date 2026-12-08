"""YAML-only types <-> JSON wire form (plan 1.6 'LLM record contract', c2-a1). Stdlib only.

The ONE implementation used by the API, the builder, the servers.yaml parser/generator and the wrapper.

to_tagged(x): JSON data stays as it is; YAML-only leaves become tags:
  datetime.date      -> {"$yaml": "date", "v": "YYYY-MM-DD"}
  datetime.datetime  -> {"$yaml": "timestamp", "v": x.isoformat()}   (naive or aware)
  non-finite float   -> {"$yaml": "float", "v": "inf" | "-inf" | "nan"}
Any other non-JSON type (bytes, set, tuple, complex, custom objects), a non-string mapping key, or a data
mapping containing the reserved key "$yaml" -> TagError.
to_native(tagged) is the exact inverse: to_native(to_tagged(x)) == x including type() of every leaf.
Malformed tags (unknown kind, extra keys, a value that does not round-trip) -> TagError.
"""

from __future__ import annotations

import datetime as dt
import math

__all__ = ["TAG", "TAG_KINDS", "TagError", "to_native", "to_tagged"]

TAG = "$yaml"
TAG_KINDS = ("date", "timestamp", "float")
_FLOATS = {"inf": math.inf, "-inf": -math.inf, "nan": math.nan}


class TagError(ValueError):
    """A value has no JSON wire form, or a tag is malformed. Messages carry the path, never the value."""


def _float_name(x: float) -> str:
    if math.isnan(x):
        return "nan"
    return "inf" if x > 0 else "-inf"


def to_tagged(x: object, path: str = "$") -> object:
    if x is None or isinstance(x, bool | int | str):
        return x
    if isinstance(x, float):
        return x if math.isfinite(x) else {TAG: "float", "v": _float_name(x)}
    if isinstance(x, dt.datetime):  # before date: datetime is a date subclass
        return {TAG: "timestamp", "v": x.isoformat()}
    if isinstance(x, dt.date):
        return {TAG: "date", "v": x.isoformat()}
    if isinstance(x, list):
        return [to_tagged(item, f"{path}[{i}]") for i, item in enumerate(x)]
    if isinstance(x, dict):
        out = {}
        for key, item in x.items():
            if not isinstance(key, str):
                raise TagError(f"{path}: mapping keys must be strings")
            if key == TAG:
                raise TagError(f"{path}: the key {TAG!r} is reserved for tags")
            out[key] = to_tagged(item, f"{path}.{key}")
        return out
    raise TagError(f"{path}: {type(x).__name__} has no JSON wire form")


def _from_tag(tag: dict, path: str) -> object:
    kind, value = tag.get(TAG), tag.get("v")
    out: object = None
    if set(tag) != {TAG, "v"} or kind not in TAG_KINDS or not isinstance(value, str):
        raise TagError(f"{path}: a tag must be {{{TAG}: date|timestamp|float, v: <string>}}")
    try:
        if kind == "date":
            out = dt.date.fromisoformat(value)
            ok = out.isoformat() == value  # type: ignore[union-attr]
        elif kind == "timestamp":
            out = dt.datetime.fromisoformat(value)
            ok = out.isoformat() == value  # type: ignore[union-attr]
        else:
            out = _FLOATS[value]
            ok = True
    except (ValueError, KeyError):
        ok = False
    if not ok:
        raise TagError(f"{path}: {kind} tag value does not round-trip")
    return out


def to_native(x: object, path: str = "$") -> object:
    if isinstance(x, list):
        return [to_native(item, f"{path}[{i}]") for i, item in enumerate(x)]
    if isinstance(x, dict):
        if TAG in x:
            return _from_tag(x, path)
        return {key: to_native(item, f"{path}.{key}") for key, item in x.items()}
    return x
