"""B4B5:s3 - every regex-driven check outside secret_guard (validate.py kinds, the source parsers) finishes a
10k-character worst-case input in < 50 ms. secret_guard itself: tests/test_secret_guard.py, DB mirror:
tests/test_schema_guards.py."""

import contextlib
import time

import pytest

from msm_inventory import validate
from msm_inventory.parsers import (
    ParseError,
    llm_registry,
    lock_audit,
    lock_registry,
    server_groups,
    ssh_config,
    ssh_sudo,
)

N = 10_000
LIMIT = 0.05

VALUES = {
    "letters": "a" * N,
    "dns_almost": ("a" * 61 + "-.") * (N // 63) + "-",
    "dashes": "a" + "-" * N,
    "dots": "a." * (N // 2),
    "spaces_tail": "    User " + "x " * (N // 2),
    "pipes": "|" * N,
    "hashes": " #" * (N // 2),
    "markers": "<!--" * (N // 4),
    "path": "/" + "a/" * (N // 2),
    "digits": "1" * N,
}


def _timed(fn, *args) -> float:
    start = time.perf_counter()
    with contextlib.suppress(validate.ValidationError, ParseError, KeyError):
        fn(*args)
    return time.perf_counter() - start


@pytest.mark.parametrize("value", sorted(VALUES))
@pytest.mark.parametrize(
    "kind", sorted([*validate.KINDS, *(f"ssh_option.{k}" for k in validate.SSH_OPTION_KEYWORDS)])
)
def test_validate_kinds_are_linear(kind, value):
    elapsed = _timed(validate.check, kind, VALUES[value])
    assert elapsed < LIMIT, f"{kind}({value}): {elapsed * 1000:.1f} ms"


@pytest.mark.parametrize("value", sorted(VALUES))
def test_artifact_text_grammar_is_linear(value):
    lines = ["Host *", "    " + VALUES[value]]
    assert _timed(validate.check_artifact_text, "ssh_config", "defaults", lines) < LIMIT


PARSERS = {
    "ssh_config": ssh_config.parse,
    "ssh_sudo": ssh_sudo.parse,
    "lock_registry": lock_registry.parse,
    "lock_audit": lock_audit.parse,
    "server_groups": server_groups.parse,
    "llm_registry": llm_registry.parse,
}


@pytest.mark.parametrize("value", sorted(VALUES))
@pytest.mark.parametrize("parser", sorted(PARSERS))
def test_parsers_are_linear_on_long_lines(parser, value):
    for text in (
        VALUES[value] + "\n",
        "# h\n" + VALUES[value] + "\n",
        'HOSTS = {\n    "' + VALUES[value] + "\n",
    ):
        elapsed = _timed(PARSERS[parser], text)
        assert elapsed < LIMIT, f"{parser}({value}): {elapsed * 1000:.1f} ms"


MARKDOWN_VALUES = {
    "brackets": "[" * N,
    "closing": "]" * N,
    "open_links": "[a](https://" * (N // 12),
    "long_text": "[" + "a" * N + "](https://example.org)",
    "long_target": "[a](https://" + "a" * N + ")",
    "amp_names": "&" + "a" * N,
    "amp_many": "&a" * (N // 2),
    "hash_refs": "&#" * (N // 2),
    "links": "[a](https://example.org)" * (N // 24),
    "lines": "[a](https://example.org)\n" * (N // 25),
    "bang": "![" * (N // 2),
}


@pytest.mark.parametrize("value", sorted(MARKDOWN_VALUES))
def test_markdown_allow_list_is_linear(value):
    """I14 cycle 6: the allow-list grammar of API-written vault text (validate.refuse_active_markdown) on
    worst-case shapes below its input cap."""
    assert len(MARKDOWN_VALUES[value]) <= validate.MARKDOWN_TEXT_MAX
    assert _timed(validate.refuse_active_markdown, "text", MARKDOWN_VALUES[value]) < LIMIT
