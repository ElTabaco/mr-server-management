"""Generators of the five local artifacts from a msm-snapshot/2 (plan 1.1, 1.5, 2.1 T26-T29B).

Each generator validates, renders, re-parses its own output with the consumer's parser and writes atomically.
Any refusal is a RenderError (nothing written); its message never contains a value.
"""

from __future__ import annotations

__all__ = ["RenderError"]


class RenderError(ValueError):
    """The snapshot cannot be rendered safely, or the output did not re-parse to the same structure."""
