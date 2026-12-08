"""ParseError: the single error type of every source parser (plan 2.1 T18). Fail closed, never echo values."""

from __future__ import annotations

__all__ = ["ParseError"]


class ParseError(ValueError):
    """A source file cannot be parsed. `line_no` is 1-based; `msg` names the rule, never the value."""

    def __init__(self, line_no: int, msg: str):
        super().__init__(f"line {line_no}: {msg}")
        self.line_no = line_no
        self.msg = msg
