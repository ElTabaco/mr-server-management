"""Parsers of the five local source formats (plan 1.1, 2.1 T18-T22). Stdlib only (servers.yaml lazily imports
PyYAML). Every parser fails closed with ParseError(line_no, msg); messages never contain a value."""

from msm_inventory.parsers.errors import ParseError

__all__ = ["ParseError"]
