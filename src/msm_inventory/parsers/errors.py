"""ParseError: the single error type of every source parser (plan 2.1 T18). Fail closed, never echo values."""

from __future__ import annotations

import math

__all__ = ["ParseError"]


class ParseError(ValueError):
    """A source file cannot be parsed. `line_no` is 1-based; `msg` names the rule, never the value."""

    def __init__(self, line_no: int, msg: str):
        super().__init__(f"line {line_no}: {msg}")
        self.line_no = line_no
        self.msg = msg


def refuse_constant(name: str) -> None:
    """json.loads(parse_constant=...): NaN/Infinity are not JSON (and not portable to jsonb) - B4B5:r9."""
    raise ValueError(f"non-finite JSON constant {name}")


def finite_float(text: str) -> float:
    """json.loads(parse_float=...): a literal overflowing to inf (1e999) is refused like Infinity, B6:n2."""
    value = float(text)
    if not math.isfinite(value):
        raise ValueError("non-finite JSON number")
    return value
