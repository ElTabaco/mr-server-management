"""T03: per-kind validation rules (plan 1.5) against tests/data/malicious_corpus.json."""

import ast
import json
import sys
from pathlib import Path

import pytest

from msm_inventory import validate

REPO = Path(__file__).resolve().parent.parent
CORPUS = json.loads((REPO / "tests" / "data" / "malicious_corpus.json").read_text(encoding="utf-8"))
ENTRIES = CORPUS["entries"]


def _id(e):
    return f"{e['kind']}-{e['payload']}-{e['expect']}-{ENTRIES.index(e)}"


@pytest.mark.parametrize("entry", [e for e in ENTRIES if e["expect"] == "reject"], ids=_id)
def test_malicious_entry_is_rejected(entry):
    with pytest.raises(validate.ValidationError):
        validate.check(entry["kind"], entry["value"])


@pytest.mark.parametrize("entry", [e for e in ENTRIES if e["expect"] == "allow"], ids=_id)
def test_allow_entry_passes(entry):
    assert validate.check(entry["kind"], entry["value"]) == entry["value"]


def test_corpus_covers_every_payload_for_every_kind():
    kinds = {e["kind"] for e in ENTRIES}
    assert kinds == set(validate.KINDS) | {f"ssh_option.{k}" for k in _corpus_option_keywords()}
    for kind in kinds:
        got = {e["payload"] for e in ENTRIES if e["kind"] == kind}
        assert set(CORPUS["payloads"]) <= got, kind
    # an allowed payload must say why it is inert
    assert all(e.get("why") for e in ENTRIES if e["expect"] == "allow" and e["payload"] in CORPUS["payloads"])


def _corpus_option_keywords():
    return {e["kind"].split(".", 1)[1] for e in ENTRIES if e["kind"].startswith("ssh_option.")}


def test_every_corpus_option_keyword_is_allowlisted():
    assert _corpus_option_keywords() <= set(validate.SSH_OPTION_KEYWORDS)


@pytest.mark.parametrize(
    "fn",
    [validate.check_host_name, validate.check_alias, validate.check_exception_id, validate.check_record_name],
)
def test_former_server_placeholder_is_rejected_as_a_name(fn):
    # c2-e7: the free-text replacement token can never become a host/alias/exception id/record name
    with pytest.raises(validate.ValidationError):
        fn("[former-server]")


@pytest.mark.parametrize("kw", ["ProxyCommand", "LocalCommand", "Match", "Include", "RemoteCommand"])
def test_dangerous_ssh_keywords_are_never_allowlisted(kw):
    assert kw.lower() not in {k.lower() for k in validate.SSH_OPTION_KEYWORDS}
    with pytest.raises(validate.ValidationError):
        validate.check_ssh_option(kw, "/bin/true")


def test_ssh_keyword_match_is_case_insensitive_and_value_is_returned_unchanged():
    assert validate.check_ssh_option("hostname", "192.0.2.10") == "192.0.2.10"
    assert validate.check_ssh_option("IDENTITYFILE", "/k/id") == "/k/id"


def test_star_pattern_only_in_defaults():
    with pytest.raises(validate.ValidationError):
        validate.check_ssh_pattern("*")
    assert validate.check_ssh_pattern("*", defaults=True) == "*"


def test_unknown_kind_is_an_error_not_a_pass():
    with pytest.raises(KeyError):
        validate.check("no_such_kind", "x")
    with pytest.raises(validate.ValidationError):
        validate.check("ssh_option.ProxyCommand", "x")


def test_non_string_values_are_rejected_for_string_kinds():
    for kind in ("host_name", "text", "markdown_cell", "secret_name"):
        with pytest.raises(validate.ValidationError):
            validate.check(kind, 5)


def test_error_message_does_not_echo_the_value():
    value = "secret-looking\nProxyCommand evil"
    with pytest.raises(validate.ValidationError) as exc:
        validate.check_text(value)
    assert "ProxyCommand" not in str(exc.value)
    assert exc.value.kind == "text"


def test_markdown_cell_escape():
    assert validate.escape_markdown_cell("a|b|c") == r"a\|b\|c"
    with pytest.raises(validate.ValidationError):
        validate.escape_markdown_cell("x -->")


def test_registry_value_dump_rule():
    assert validate.check_registry_value(["a", "#b"]) == ["a", "#b"]
    with pytest.raises(validate.ValidationError):
        validate.check_registry_value({"k": ["x #y"]})
    with pytest.raises(validate.ValidationError):
        validate.check_registry_value({"Bad Key": "x"})


def _stdlib_only(path: Path) -> set[str]:
    tree = ast.parse(path.read_text(encoding="utf-8"))
    mods = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            mods |= {a.name.split(".")[0] for a in node.names}
        elif isinstance(node, ast.ImportFrom) and node.level == 0 and node.module:
            mods.add(node.module.split(".")[0])
    return {m for m in mods if m not in sys.stdlib_module_names and m != "msm_inventory"}


@pytest.mark.parametrize("name", ["validate.py", "secret_guard.py"])
def test_cli_modules_are_stdlib_only(name):
    assert _stdlib_only(REPO / "src" / "msm_inventory" / name) == set()


def test_msm_api_re_exports_both_modules():
    from msm_api import secret_guard as api_sg
    from msm_api import validate as api_v
    from msm_inventory import secret_guard

    for name in validate.__all__:
        assert getattr(api_v, name) is getattr(validate, name)
    for name in secret_guard.__all__:
        assert getattr(api_sg, name) is getattr(secret_guard, name)


# ---------------------------------------------------------------- B2 rework (v1, v2, r11)


@pytest.mark.parametrize("kw", ["StrictHost\u212aeyChecking", "Pub\u212aeyAuthentication", "Ho\u017ftName"])
def test_non_ascii_keyword_spellings_are_refused(kw):
    with pytest.raises(validate.ValidationError):
        validate.check_ssh_keyword(kw)
    with pytest.raises(validate.ValidationError):
        validate.check_ssh_option(kw, "yes")


@pytest.mark.parametrize(
    "value",
    [
        "a\ud800b",
        "x\u202ey",
        "x\u2066y",
        "a\u200bb",
        "\ufeffbom",
        "x\u200fy",
        "a\u2069b",
        "x\u061cy",
        "x\u180ey",
    ],
)
@pytest.mark.parametrize("kind", ["text", "comment", "markdown_cell", "registry_value"])
def test_surrogates_bidi_and_zero_width_controls_are_refused(kind, value):
    with pytest.raises(validate.ValidationError):
        validate.check(kind, value)


def test_non_finite_registry_numbers_are_refused():
    for bad in (float("nan"), float("inf"), [float("-inf")]):
        with pytest.raises(validate.ValidationError):
            validate.check_registry_value(bad)


def test_markdown_cell_escape_handles_a_trailing_backslash():
    assert validate.escape_markdown_cell("a\\") == "a\\\\"
    assert validate.escape_markdown_cell("a\\|b") == "a\\\\\\|b"


# ---------------------------------------------------------------- B4B5:c1


@pytest.mark.parametrize("line", ["Match all", "    ProxyCommand none", "X = 1", "  - name: x", "", " # x"])
def test_a_comment_must_start_with_a_hash(line):
    with pytest.raises(validate.ValidationError):
        validate.check_comment(line)


@pytest.mark.parametrize("line", ["#", "# x", "#x", "# Match all"])
def test_hash_lines_are_comments(line):
    assert validate.check_comment(line) == line


# ---------------------------------------------------------------- B10-D2: llm_registry header blank lines


def test_the_llm_registry_header_may_end_with_blank_lines_only():
    validate.check_artifact_text("llm_registry", "header", ["# a", "# b", ""])
    validate.check_artifact_text("llm_registry", "header", ["# a", "", ""])
    for lines in (["", "# a"], ["# a", "", "# b"], [""]):
        with pytest.raises(validate.ValidationError):
            validate.check_artifact_text("llm_registry", "header", lines)
    validate.check_artifact_text("lock_registry", "header", ["# a", ""])  # B16-D1 (c): server-lock's dump()
    for lines in (["", "# a"], ["# a", "", "# b"], [""]):
        with pytest.raises(validate.ValidationError):
            validate.check_artifact_text("lock_registry", "header", lines)
    with pytest.raises(validate.ValidationError):
        validate.check_artifact_text("ssh_config", "header", ["# a", ""])


# ---------------------------------------------------------------- B11-D1 (TFIX): note cap


def test_note_text_takes_up_to_16384_characters_and_text_keeps_2000():
    assert validate.NOTE_MAX == 16384 and validate.TEXT_MAX == 2000
    note = ("note text " * 2000)[:16384]
    assert validate.check_note(note) == note
    with pytest.raises(validate.ValidationError) as info:
        validate.check_note(note + "x")
    assert "16384" in info.value.reason
    with pytest.raises(validate.ValidationError):
        validate.check_note("line one\nline two")
    with pytest.raises(validate.ValidationError):
        validate.check_text("t" * 2001)


# ---------------------------------------------------------------- B16-D1 (b): journal free text


@pytest.mark.parametrize("value", ["one line", "first line\nsecond line", "a\n\nb", "ä – ✓\nok"])
def test_b16_d1_journal_text_keeps_line_feeds(value):
    assert validate.check_journal_text(value) == value


@pytest.mark.parametrize("value", ["a\rb", "a\x07b", "a\u2028b", "a\x00", "a\tb", "x" * 2001, 7])
def test_b16_d1_journal_text_refuses_every_other_control_character(value):
    with pytest.raises(validate.ValidationError):
        validate.check_journal_text(value)
    with pytest.raises(validate.ValidationError):
        validate.check_text("a\nb")


def test_b17_j2_journal_text_cap_counts_line_feeds():
    at_cap = "x" * 999 + "\n" + "y" * 999 + "\n"
    assert validate.check_journal_text(at_cap) == at_cap
    with pytest.raises(validate.ValidationError):
        validate.check_journal_text("x" * 1000 + "\n" + "y" * 999 + "\n")


@pytest.mark.parametrize(
    ("line", "names", "starts"),
    [
        ("# mr-beta-server: LLM node", ["mr-beta-server", "mr-beta"], True),
        ("# mr-beta node", ["mr-beta-server", "mr-beta"], True),
        ("# mr-beta-serverX", ["mr-beta-server"], False),
        ("#mr-beta-server", ["mr-beta-server"], False),
        ("# LLM node mr-beta-server", ["mr-beta-server"], False),
        ("# 192.0.2.10 box", ["mr-alpha", "192.0.2.10"], True),
        ("# 192x0x2x10 box", ["192.0.2.10"], False),
        ("# anything", [], False),
    ],
)
def test_issue14_ssh_host_comment_start_is_the_parser_split_rule(line, names, starts):
    """The ssh_config split rule (a host's comment starts at `# <one of its Host patterns>` + word boundary),
    shared by parsers/ssh_config and the API's comment_before write (issue #14)."""
    assert validate.is_ssh_host_comment_start(line, names) is starts


SUDO_COMMENT_LINES = [
    ("#", True),
    ("# x", True),
    ("#  two spaces inside", True),
    ("# compute, model B", True),
    ("#nospace", False),
    ("#!x", False),
    ("##", False),
    ("#\u00a0nbsp", False),
    ("# ", False),
    ("# trailing ", False),
    ("# trailing nbsp\u00a0", False),
    ("# two\nlines", False),
    ("no hash", False),
]


@pytest.mark.parametrize(("line", "ok"), SUDO_COMMENT_LINES)
def test_issue14_ssh_sudo_comment_rule(line, ok):
    """The ssh-sudo comment line rule (the parser stores `#` alone or `# ...` stripped): shared by
    parsers/ssh_sudo, the generator, snapshot.validate and the API's comment_before write."""
    if ok:
        assert validate.check_ssh_sudo_comment(line) == line
    else:
        with pytest.raises(validate.ValidationError) as exc:
            validate.check_ssh_sudo_comment(line)
        assert exc.value.kind == "comment"
        assert len(line) < 4 or line not in str(exc.value)  # never the value


@pytest.mark.parametrize(("line", "ok"), SUDO_COMMENT_LINES)
def test_issue14_ssh_sudo_comment_rule_equals_the_parser_round_trip(line, ok):
    """ok <=> the line rendered 4-space indented before an entry parses back to exactly that line."""
    from msm_inventory.parsers import ParseError, ssh_sudo

    text = f'HOSTS = {{\n    {line}\n    "MR_X_SUDO": ("mr-x", "x"),\n}}\nPASSWORD_LOGIN = set()\n'
    try:
        round_trips = ssh_sudo.parse(text).entries[0].comment_before == [line]
    except ParseError:
        round_trips = False
    assert round_trips is ok


@pytest.mark.parametrize(
    ("line", "names", "starts"),
    [
        ("# abc- note", ["abc-"], True),
        ("# abc-x", ["abc-"], False),
        ("# abc.", ["abc."], True),
        ("# mr-gamma-nas.lan storage", ["mr-gamma-nas"], True),
        ("# mr-gamma-nas-2 note", ["mr-gamma-nas"], True),
        ("# mr-gamma-nas_2 note", ["mr-gamma-nas"], False),
    ],
)
def test_issue14_ssh_host_comment_start_a_name_is_followed_by_a_non_word_character(line, names, starts):
    """REL-2: the name is followed by the end or a non-word character - for every name shape (a name may
    end in '-' or '.', where a regex word boundary means the opposite)."""
    assert validate.is_ssh_host_comment_start(line, names) is starts


RENAME_LINES = [
    ("# mr-gamma-nas.lan storage", ["mr-gamma-nas"]),
    ("# mr-gamma-nas-2 note", ["mr-gamma-nas"]),
    ("# mr-gamma-nas: storage", ["mr-gamma-nas"]),
    ("# mr-gamma-nas", ["mr-gamma-nas"]),
    ("# abc- note", ["abc-"]),
    ("# gamma.x y", ["mr-gamma-nas", "gamma"]),
]


@pytest.mark.parametrize(("line", "names"), RENAME_LINES)
@pytest.mark.parametrize("new", ["mr-omega", "mr-omega-", "mr-omega.", "o"])
def test_issue14_a_host_comment_start_still_starts_the_comment_after_a_rename(line, names, new):
    """REL-2: the rename rewrite (validate.rename_ssh_host_comment, used by POST .../rename) keeps every
    accepted first line attributable to the renamed host, so `inventory generate` never refuses it."""
    assert validate.is_ssh_host_comment_start(line, names)
    for old in names:
        tokens = {old: new}
        renamed = validate.rename_ssh_host_comment(line, tokens, names)
        assert validate.is_ssh_host_comment_start(renamed, [tokens.get(n, n) for n in names]), renamed
    assert validate.rename_ssh_host_comment("# other text", {"mr-gamma-nas": new}, names) == "# other text"


@pytest.mark.parametrize(
    ("line", "tokens", "patterns", "renamed"),
    [
        # the matching pattern itself is renamed -> rewritten (REL-2 cases)
        (
            "# mr-gamma-nas.lan storage",
            {"mr-gamma-nas": "mr-omega-nas"},
            ["mr-gamma-nas"],
            "# mr-omega-nas.lan storage",
        ),
        (
            "# mr-gamma-nas-2 note",
            {"mr-gamma-nas": "mr-omega-nas"},
            ["mr-gamma-nas"],
            "# mr-omega-nas-2 note",
        ),
        (
            "# mr-gamma-nas: storage",
            {"mr-gamma-nas": "mr-omega-nas"},
            ["mr-gamma-nas"],
            "# mr-omega-nas: storage",
        ),
        ("# mr-eta x", {"mr-eta": "eta"}, ["mr-eta-device", "mr-eta"], "# eta x"),
        # r8 (a): an alias-only rename; the line starts with the UNCHANGED longer pattern -> unchanged
        (
            "# mr-eta-device: example container host",
            {"mr-eta": "eta"},
            ["mr-eta-device", "mr-eta", "192.0.2.50"],
            "# mr-eta-device: example container host",
        ),
        # r8 (b): a kept alias pattern extends the renamed name -> unchanged
        (
            "# mr-gamma-nas.lan storage",
            {"mr-gamma-nas": "mr-omega-nas"},
            ["mr-gamma-nas", "mr-gamma-nas.lan"],
            "# mr-gamma-nas.lan storage",
        ),
        # REL-5 (1): the renamed host name is not a pattern, the line names a longer pattern -> unchanged
        (
            "# mr-gamma-nas.lan storage",
            {"mr-gamma-nas": "mr-gamma-store"},
            ["mr-gamma-nas.lan", "192.0.2.30"],
            "# mr-gamma-nas.lan storage",
        ),
        # REL-5 (2): alias 'nas' (no pattern) renamed, pattern 'nas.lan' kept -> unchanged
        (
            "# nas.lan storage box",
            {"nas": "store"},
            ["nas.lan", "mr-gamma-nas"],
            "# nas.lan storage box",
        ),
        # both renamed: the longest matching pattern decides
        (
            "# mr-eta-device: x",
            {"mr-eta": "eta", "mr-eta-device": "mr-omega"},
            ["mr-eta-device", "mr-eta"],
            "# mr-omega: x",
        ),
        # I14:r13 (E): host mr-eta-device (no pattern), alias/pattern mr-eta -> eta: the pattern decides
        (
            "# mr-eta-device: example container host",
            {"mr-eta": "eta"},
            ["mr-eta", "192.0.2.50"],
            "# eta-device: example container host",
        ),
        # I14:r13 (F): the host name mr-eta-device (no pattern) is renamed; the pattern mr-eta is kept
        (
            "# mr-eta-device: example container host",
            {"mr-eta-device": "mr-zeta-box"},
            ["mr-eta", "192.0.2.50"],
            "# mr-eta-device: example container host",
        ),
        # REL-7 V1: host mr-gamma-nas.lan (no pattern), alias/pattern mr-gamma-nas renamed
        (
            "# mr-gamma-nas.lan storage",
            {"mr-gamma-nas": "mr-gamma-store"},
            ["mr-gamma-nas", "192.0.2.30"],
            "# mr-gamma-store.lan storage",
        ),
        # REL-7 V2: aliases nas + nas.lan, patterns nas + IP, 'nas' renamed
        ("# nas.lan storage box", {"nas": "store"}, ["nas", "192.0.2.30"], "# store.lan storage box"),
        # REL-7 V3: kept alias mr-gamma-nas-2 is no pattern; the host name (a pattern) is renamed
        (
            "# mr-gamma-nas-2 second NIC note",
            {"mr-gamma-nas": "mr-gamma-store"},
            ["mr-gamma-nas", "192.0.2.30"],
            "# mr-gamma-store-2 second NIC note",
        ),
        # REL-7 reverse: a renamed alias nas-box is no pattern and extends the kept pattern nas
        ("# nas-box x", {"nas-box": "store"}, ["nas", "192.0.2.30"], "# nas-box x"),
    ],
)
def test_issue14_rename_rewrites_only_a_lead_that_is_itself_a_renamed_pattern(
    line, tokens, patterns, renamed
):
    """I14:r8 / REL-5 / I14:r13 / REL-7: the lead is matched over the entry's OLD Host patterns only (longest
    first, the parser's split rule) and rewritten only when that pattern is itself renamed - never by a host
    name or alias that is no pattern, never a prefix of an unchanged pattern."""
    assert validate.is_ssh_host_comment_start(line, patterns)
    assert validate.rename_ssh_host_comment(line, tokens, patterns) == renamed
    new_patterns = list(dict.fromkeys(tokens.get(p, p) for p in patterns))
    assert validate.is_ssh_host_comment_start(renamed, new_patterns)


_PIECES = ["nas", "mr", "eta", "a", "b2", "x", "lan", "0"]
_SEPARATORS = ["-", ".", "_", ""]
_TAILS = ["", " x", ": note", ".lan y", "-2 z", "_x", "x", "-", ".", "-box q", "/p", "2"]


def _random_name(rnd) -> str:
    parts = [rnd.choice(_PIECES) for _ in range(rnd.randint(1, 3))]
    name = parts[0]
    for part in parts[1:]:
        name += rnd.choice(_SEPARATORS) + part
    return name + rnd.choice(["", "", "", "-", "."])


def _random_rename_case(rnd):
    """Host name, aliases, the entry's Host patterns (an import may omit any name or add other patterns),
    the rename tokens (old -> new, only the host name and aliases) and a first comment line."""
    pool = list(dict.fromkeys(_random_name(rnd) for _ in range(rnd.randint(2, 6))))
    name, aliases = pool[0], pool[1:]
    patterns = [n for n in pool if rnd.random() < 0.6] or [rnd.choice(pool)]
    patterns += [_random_name(rnd) for _ in range(rnd.randint(0, 2))]
    patterns = list(dict.fromkeys(patterns))
    renamed = [n for n in pool if rnd.random() < 0.5] or [name]
    tokens = {old: _random_name(rnd) for old in renamed}
    tokens = {o: n for o, n in tokens.items() if o != n}
    lead = rnd.choice([*pool, *patterns, *tokens.values(), _random_name(rnd)])
    return name, aliases, patterns, tokens, "# " + lead + rnd.choice(_TAILS)


def test_issue14_property_an_accepted_first_line_is_still_accepted_after_any_rename():
    """I14:r13 / REL-7 property (seeded, bounded): for generated name sets (host name and aliases that may or
    may not be Host patterns, extra patterns, names ending in '-' or '.') and first lines, a line the API /
    parser accepts before a rename is accepted after it for the renamed patterns, and it is rewritten only
    when its matched pattern is itself renamed."""
    import random

    rnd = random.Random(1413)
    accepted = 0
    for _ in range(20000):
        _name, _aliases, patterns, tokens, line = _random_rename_case(rnd)
        if not validate.is_ssh_host_comment_start(line, patterns):
            continue
        accepted += 1
        after = validate.rename_ssh_host_comment(line, tokens, patterns)
        new_patterns = list(dict.fromkeys(tokens.get(p, p) for p in patterns))
        assert validate.is_ssh_host_comment_start(after, new_patterns), (line, patterns, tokens, after)
        longest_first = sorted(patterns, key=len, reverse=True)
        lead = next(p for p in longest_first if validate.is_ssh_host_comment_start(line, [p]))
        assert (after != line) == (lead in tokens and tokens[lead] != lead), (line, patterns, tokens, after)
    assert accepted > 5000


def test_every_validate_name_used_by_another_module_is_in_all():
    """I14:r12: the shared rules other modules import (rename_ssh_host_comment, SSH_SUDO_COMMENT_RE, ...) are
    part of validate's public surface (__all__)."""
    import re
    from pathlib import Path

    used = set()
    for path in (Path(__file__).resolve().parents[1] / "src").rglob("*.py"):
        text = path.read_text(encoding="utf-8")
        prefixes = ["validate"] + (["v"] if re.search(r"import validate as v\b", text) else [])
        for prefix in prefixes:
            used |= set(re.findall(r"(?<![\w.])" + prefix + r"\.([A-Za-z]\w*)", text))
    public = {name for name in used if hasattr(validate, name)}
    assert {"rename_ssh_host_comment", "SSH_SUDO_COMMENT_RE"} <= public
    assert sorted(public - set(validate.__all__)) == []


@pytest.mark.parametrize(
    ("value", "ok"),
    [
        ("ssh key, sudo via vault", True),
        ("see [notes](Server-Groups.md#media) and [docs](https://example.org/x)", True),
        ("RAM > 16 GB, disk < 2 TB", True),
        ("a | b \\ c", True),
        ("[mail](mailto:owner@example.org)", True),
        ("<img src=x onerror=alert(1)>", False),
        ("text </td> more", False),
        ("a <b>bold</b>", False),
        ("<!DOCTYPE x>", False),
        ("<?xml x?>", False),
        ("<https://example.org>", False),  # an autolink is a raw tag shape too
        ("![tracker](https://example.org/p.png)", False),
        ("![local](img.png)", False),
        ("[x](javascript:alert(1))", False),
        ("[x]( data:text/html,x)", False),
        ("a <!-- b", False),
        # I14:r14: '<' is refused only where it starts a tag ('<' + letter, '/', '!' or '?')
        ("a < b", True),
        ("a<b", False),
        ("temp <warn", False),
    ],
)
def test_sec3_an_api_written_vault_cell_is_plain_text_and_links(value, ok):
    """SEC-3 (issue #14 audit): a cell written through the API (PATCH .../vault-row) holds plain text and
    links only - no raw HTML tag, no image (a remote image is a tracker in the owner's vault note), no link
    with a scheme other than http(s) / mailto. Owner-written cells (import) keep check_markdown_cell."""
    if ok:
        assert validate.check_api_markdown_cell(value) == value
    else:
        with pytest.raises(validate.ValidationError) as exc:
            validate.check_api_markdown_cell(value)
        assert exc.value.kind == "markdown_cell" and value not in str(exc.value)


SEC3_ENCODED_SCHEMES = [
    # audit SEC-3 (cycle 3) and I14:r14: a character reference in the scheme - CommonMark decodes it
    "[x](javascript&colon;alert(1))",
    "[x](javascript&#58;alert(1))",
    "[x](&#106;avascript:alert(1))",
    "[x](&#x6A;avascript:alert(1))",
    "[x](<&#106;avascript:alert(1)>)",
    "[x](data&colon;text/html,x)",
    "[x](data&#x3a;text/html,x)",
    "[x](file&colon;///etc/hosts)",
    "[x](obsidian&colon;//open?vault=v)",
    "[x](smb&colon;//evil.example/share)",
    # the scheme compared case-insensitively, other schemes and obfuscations
    "[x](JavaScript:alert(1))",
    "[x](JAVASCRIPT&COLON;alert(1))",
    "[x](vbscript:x)",
    "[x](javascript&amp;colon;alert(1))",
    "[x](java&#9;script:alert(1))",
    "[x](java&#x200B;script:alert(1))",
    "[x](javascript\\:alert(1))",
    "[x](< javascript:alert(1)>)",
    "[x](  javascript:alert(1))",
    "see [a](https://example.org) and [b](obsidian:open)",
    # nested references beyond the decode bound: refused, not decoded forever
    "[x](javascript&" + "amp;" * 12 + "colon;alert(1))",
]


@pytest.mark.parametrize("value", SEC3_ENCODED_SCHEMES)
def test_sec3_a_link_target_is_judged_after_decoding_character_references(value):
    """SEC-3 / I14:r14: the link target is judged after html.unescape (repeated until stable, bounded) and
    case-insensitively - only http(s) / mailto or a target without a scheme pass."""
    with pytest.raises(validate.ValidationError) as exc:
        validate.check_api_markdown_cell(value)
    assert exc.value.kind == "markdown_cell" and value not in str(exc.value)


SEC3_WHITESPACE_BEFORE_SCHEME = [
    # audit SEC-3 (cycle 4): Unicode white space in front of the scheme - literal or as a character
    # reference - is dropped by renderers and browsers like an ASCII space, so the scheme behind it is judged
    "[x](\u00a0javascript:alert(1))",
    "[x](&nbsp;obsidian://x)",
    "[x](\u3000smb://x)",
    "[x](\u3000obsidian://open?vault=v)",
    "[x](&nbsp;javascript:alert(1))",
    "[x](&#x2028;obsidian://open)",
    "[x](&emsp;smb://evil.example/share)",
    "[x](\u1680javascript:alert(1))",
    "[x](\u2000javascript:alert(1))",
    "[x](\u2003javascript:alert(1))",
    "[x](\u2009javascript:alert(1))",
    "[x](\u202fjavascript:alert(1))",
    "[x](\u205fjavascript:alert(1))",
    # zero-width characters in front of the scheme (only as a character reference: the literal characters are
    # refused by the single-line check before the link rule)
    "[x](&#x200B;javascript:alert(1))",
    "[x](&zwnj;obsidian://x)",
    "[x](&zwj;smb://x)",
    "[x](&NoBreak;javascript:alert(1))",
    "[x](&#xFEFF;javascript:alert(1))",
    "[x](&#xFEFF;&nbsp;javascript:alert(1))",
    "[x](&#xFEFF;\u00a0 &nbsp;javascript:alert(1))",
    "[x](<\u00a0javascript:alert(1)>)",
]


@pytest.mark.parametrize("value", SEC3_WHITESPACE_BEFORE_SCHEME)
def test_sec3_unicode_white_space_before_the_scheme_does_not_hide_it(value):
    """audit SEC-3 (cycle 4): the skipped prefix of a link target holds all Unicode white space (also from a
    character reference such as '&nbsp;') and the zero-width characters, so the scheme behind it is judged."""
    with pytest.raises(validate.ValidationError) as exc:
        validate.check_api_markdown_cell(value)
    assert exc.value.kind == "markdown_cell" and value not in str(exc.value)


@pytest.mark.parametrize(
    "value",
    [
        "[x](\u00a0https://example.org)",
        "[x](\u3000HTTPS://example.org)",
        "[x](&nbsp;Server-Groups.md#media)",
        "[x](&#x200B;#media)",
        "[x](&#x200B;https://example.org)",
        "[x](&zwnj;&nbsp;mailto:owner@example.org)",
    ],
)
def test_sec3_http_and_relative_targets_after_unicode_white_space_stay(value):
    assert validate.check_api_markdown_cell(value) == value


@pytest.mark.parametrize(
    "value",
    [
        "[x](HTTPS://example.org)",
        "[x](Https://example.org)",
        "[m](MAILTO:owner@example.org)",
        "[x](https://example.org/?a=1&amp;b=2)",
        "[x](https://example.org/a:b)",
        "[x](#media)",
        "[x](docs/page.md?x=1)",
        '[x]( https://example.org "title")',
        "R&amp;D, a &amp; b, 5 &lt; 6",
        "a &colon; b",
    ],
)
def test_sec3_http_links_in_any_case_and_plain_entities_stay(value):
    """I14:r14: 'HTTPS://' is an http(s) link (schemes are case-insensitive); entities in plain text and an
    encoded '&' inside an http(s) target stay."""
    assert validate.check_api_markdown_cell(value) == value


@pytest.mark.parametrize(
    "value",
    ["[x](R&D.md)", "[x](R&amp;D.md)", "[x](a_b:c.md)", "[x](1x:y)", "see [x](notes&more)"],
)
def test_r20_a_refused_target_without_a_scheme_names_the_rule(value):
    """I14:r20: a relative target with ':' or '&' before its first '/', '?' or '#' is refused with a reason
    that says what to change (fixed text, the value is not echoed)."""
    with pytest.raises(validate.ValidationError) as exc:
        validate.check_api_markdown_cell(value)
    reason = exc.value.reason
    assert "without a scheme" in reason and "':'" in reason and "'&'" in reason and "'./'" in reason
    assert value not in reason and "R&D" not in reason and "notes" not in reason


@pytest.mark.parametrize("value", ["[x](javascript:alert(1))", "[x](obsidian&colon;//open)", "[t](tel:+1)"])
def test_r20_a_refused_scheme_names_the_allowed_schemes(value):
    with pytest.raises(validate.ValidationError) as exc:
        validate.check_api_markdown_cell(value)
    assert "http, https or mailto" in exc.value.reason and "without a scheme" not in exc.value.reason
    assert value not in exc.value.reason


@pytest.mark.parametrize("value", ["[x](./R&D.md)", "[x](a/R&D.md)", "[x](page?a=1&b=2)", "[x](#a:b)"])
def test_r20_the_way_out_the_reason_names_is_accepted(value):
    assert validate.check_api_markdown_cell(value) == value


SEC4_DEFINITIONS = [
    # audit SEC-4 / I14:r18 (cycle 4): a link reference definition gives any '[label]' in the note a target
    # with any scheme, so no API-written line may hold one - whatever its target
    "[x]: javascript:alert(1)",
    "[x]: obsidian&colon;//open?vault=v",
    "[a]: https://example.org",
    "   [a]: javascript:alert(1)",
    "[a]:",  # the destination may follow on the next line
    '[a]: <javascript:alert(1)> "title"',
    "[a\\]b]: javascript:alert(1)",  # an escaped bracket in the label
    "\u00a0[a]: javascript:alert(1)",
    # inside a block quote or a list item a definition is still document-wide
    "> [a]: javascript:alert(1)",
    "> > [a]: javascript:alert(1)",
    "- [a]: javascript:alert(1)",
    "* [a]: javascript:alert(1)",
    "+ [a]: javascript:alert(1)",
    "1. [a]: javascript:alert(1)",
    "12) [a]: javascript:alert(1)",
]


@pytest.mark.parametrize("value", SEC4_DEFINITIONS)
def test_sec4_a_line_that_is_a_link_reference_definition_is_refused(value):
    with pytest.raises(validate.ValidationError) as exc:
        validate.refuse_active_markdown("text", value)
    assert exc.value.kind == "text" and value not in str(exc.value)
    with pytest.raises(validate.ValidationError):
        validate.refuse_active_markdown("text", "Example omega nodes.\n" + value)


@pytest.mark.parametrize(
    "value",
    [
        "see [x](",
        "see [x](   ",
        "see [x](javas",
        "see [x](https://example.org) and [y](",
    ],
)
def test_sec4_a_line_ending_inside_a_link_target_is_refused(value):
    """I14:r18: a link target may continue on the next line ('see [x](' + 'javascript:alert(1))'), so a line
    must not end inside one."""
    with pytest.raises(validate.ValidationError) as exc:
        validate.refuse_active_markdown("text", value)
    assert exc.value.kind == "text" and value not in str(exc.value)


@pytest.mark.parametrize(
    "text",
    [
        "Example omega nodes, see [x](\njavascript:alert(1))",
        "see [x](\n  obsidian://open?vault=v)",
        "[omega\nnodes]: javascript:alert(1)\nsee [omega nodes]",
        "[omega\nnodes]:\nhttps://example.org",
    ],
)
def test_sec4_text_of_several_lines_is_judged_as_one(text):
    """I14:r18: group intro lines render as one paragraph; judged joined with '\\n', a link target or a
    definition label that spans lines is seen."""
    with pytest.raises(validate.ValidationError):
        validate.refuse_active_markdown("text", text)


@pytest.mark.parametrize(
    "value",
    [
        "[note] text: more",
        "x [a]: y",
        "Note: see [a] later",
        "[docs][a]",
        "see [a][] and [b]",
        "see [x](https://example.org) and [y](#media)",
        "RAM > 16 GB, R&amp;D, a < b",
        "Example omega nodes.\nSee [notes](Server-Groups.md#media).",
    ],
)
def test_sec4_reference_links_and_brackets_without_a_definition_stay(value):
    """'[docs][a]' and '[a]' are harmless while no API-written line can define '[a]'; brackets and colons in
    text stay."""
    assert validate.refuse_active_markdown("text", value) == value
