"""Cheap structural limits of a JSON write body (PERF-3 of the issue #14 audit).

A route checks these FIRST - before the secret scan (msm_api.secret_guard) and before lock_key_paths walk the
whole body - so one oversized rw request cannot hold a worker thread for seconds. The walk is iterative (no
RecursionError), stops at the first limit it crosses (a dict of 80000 keys is refused after one len()), and
the refusal is a fixed text that never names a key or a value.
"""

from __future__ import annotations

from dataclasses import dataclass

__all__ = ["Limits", "refusal"]


@dataclass(frozen=True)
class Limits:
    depth: int  # containers nested (the body itself = 1)
    items: int  # dict keys + list elements, summed over the whole body
    key: int  # characters of one dict key
    string: int  # characters of one string value
    chars: int  # characters of all keys and string values together


def refusal(body: object, limits: Limits) -> str | None:
    """The fixed reason BODY crosses LIMITS, or None."""
    stack: list[tuple[object, int]] = [(body, 1)]
    items = chars = 0
    while stack:
        node, depth = stack.pop()
        if isinstance(node, dict | list):
            if depth > limits.depth:
                return f"nested deeper than {limits.depth} levels"
            items += len(node)
            if items > limits.items:
                return f"more than {limits.items} keys and list items"
            children = node.values() if isinstance(node, dict) else node
            if isinstance(node, dict):
                for key in node:
                    if isinstance(key, str):
                        if len(key) > limits.key:
                            return f"a key longer than {limits.key} characters"
                        chars += len(key)
            stack.extend((child, depth + 1) for child in children)
        elif isinstance(node, str):
            if len(node) > limits.string:
                return f"a string longer than {limits.string} characters"
            chars += len(node)
        if chars > limits.chars:
            return f"more than {limits.chars} characters of text"
    return None
