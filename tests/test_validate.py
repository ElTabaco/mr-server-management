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


# ---------------------------------------------------------------- I14 cycle 6: strict allow-list
# Text the API writes into the owner's Server-Groups.md (vault cells, a group's vault heading / intro /
# columns) is plain text plus links written exactly as [text](https://...), [text](http://...) or
# [text](mailto:...). Anything else holding '[', ']', '`', '<', '{', a character reference (&name; &#n;
# &#xh;), a control or a format character is refused (owner decision, cycle 6). Imports keep their own rule.

ALLOW_LIST_REFUSED = [
    # raw HTML, autolinks, images (cycles 1-3)
    "<img src=x onerror=alert(1)>",
    "text </td> more",
    "a <b>bold</b>",
    "<!DOCTYPE x>",
    "<?xml x?>",
    "<https://example.org>",
    "a < b",
    "a<b",
    "RAM > 16 GB, disk < 2 TB",
    "![tracker](https://example.org/p.png)",
    "see ![t](http://evil.example/p.png)",
    "\\![x](https://example.org)",
    "![local](img.png)",
    # schemes other than http(s) / mailto, also encoded (cycles 2-3, I14:r14)
    "[x](javascript:alert(1))",
    "[x]( data:text/html,x)",
    "[x](javascript&colon;alert(1))",
    "[x](javascript&#58;alert(1))",
    "[x](&#106;avascript:alert(1))",
    "[x](&#x6A;avascript:alert(1))",
    "[x](<&#106;avascript:alert(1)>)",
    "[x](data&#x3a;text/html,x)",
    "[x](file&colon;///etc/hosts)",
    "[x](obsidian&colon;//open?vault=v)",
    "[x](smb&colon;//evil.example/share)",
    "[x](JavaScript:alert(1))",
    "[x](JAVASCRIPT&COLON;alert(1))",
    "[x](vbscript:x)",
    "[x](javascript&amp;colon;alert(1))",
    "[x](java&#9;script:alert(1))",
    "[x](javascript\\:alert(1))",
    "[x](< javascript:alert(1)>)",
    "see [a](https://example.org) and [b](obsidian:open)",
    "[x](javascript&" + "amp;" * 12 + "colon;alert(1))",
    "[t](tel:+1)",
    "[x](ftp://example.org/x)",
    # Unicode white space / zero-width characters before the scheme (cycle 4)
    "[x](\u00a0javascript:alert(1))",
    "[x](&nbsp;obsidian://x)",
    "[x](\u3000smb://x)",
    "[x](&#x2028;obsidian://open)",
    "[x](&emsp;smb://evil.example/share)",
    "[x](\u1680javascript:alert(1))",
    "[x](\u2003javascript:alert(1))",
    "[x](&#x200B;javascript:alert(1))",
    "[x](&zwnj;obsidian://x)",
    "[x](&#xFEFF;&nbsp;javascript:alert(1))",
    "[x](\u00a0https://example.org)",
    "[x]( https://example.org)",
    # code spans hide a scheme from a deny rule; python-markdown drops them (audit cycle 5, SEC-3)
    "[x](` `javascript:alert(1))",
    "[docs](`\u00a0`obsidian://open?vault=v)",
    "[x](java` `script:alert(1))",
    "use `ssh -p 22` and [docs](https://example.org/a`b`)",
    "`code`",
    # link reference definitions, also behind containers (cycle 4 SEC-4, cycle 5 SEC-4, I14:r23)
    "[x]: javascript:alert(1)",
    "[a]: https://example.org",
    "   [a]: javascript:alert(1)",
    "[a]:",
    '[a]: <javascript:alert(1)> "title"',
    "[a\\]b]: javascript:alert(1)",
    "\u00a0[a]: javascript:alert(1)",
    "> [a]: javascript:alert(1)",
    "- [a]: javascript:alert(1)",
    "1. [a]: javascript:alert(1)",
    "12) [a]: javascript:alert(1)",
    "1234567890. [a]: javascript:alert(1)",
    "1234567890. [a]: obsidian://open?vault=v",
    "\u0661\u0662\u0663\u0664\u0665\u0666\u0667\u0668\u0669\u0660. [a]: javascript:alert(1)",
    ":   [a]: javascript:alert(1)",
    ": [a]: obsidian://open?vault=v",
    "*[x]: javascript:alert(1)",
    # attribute lists (python-markdown attr_list, I14:r23) - with and without the ':'
    '[x](https://example.org){: href="javascript:alert(1)" }',
    'see [x](https://example.org){href="javascript:alert(1)"}',
    'see [x](https://example.org){: onclick="alert(1)" }',
    "{: onclick=alert(1)}",
    "text {#id .c}",
    # brackets outside the exact link form: reference links, wiki links, footnotes, a line ending in a target
    "[note] text: more",
    "x [a]: y",
    "[docs][a]",
    "see [a][] and [b]",
    "[[wiki]]",
    "[^1]",
    "a ] b",
    "see [x](",
    "see [x](https://example.org) and [y](",
    "[x](https://example.org",
    "[](https://example.org)",
    "[x](https://)",
    "[x](mailto:)",
    "[x](http:/example.org)",
    "[x](//evil.example/x)",
    # scheme letters by Unicode case folding: U+017F for 's', U+0131 / U+0130 for 'i' (audit SEC-5, I14:r26)
    "[x](http\u017f://example.org/a)",
    "[x](HTTP\u017f://example.org/a)",
    "[x](ma\u0131lto:a@b.c)",
    "[x](MA\u0130LTO:a@b.c)",
    "see [a](https://example.org) and [x](http\u017f://example.org/a)",
    # relative targets and titles: not in the allowed form
    "[notes](Server-Groups.md#media)",
    "[x](#media)",
    "[x](docs/page.md?x=1)",
    "[x](./R&D.md)",
    "[x](R&D.md)",
    '[x](https://example.org "title")',
    "[x](https://example.org/a b)",
    "[x](https://example.org/(x))",
    "[x](https://exa\\mple.org)",
    "[x](https://example.org/a'b')",
    # character references anywhere (owner: 'an &-code')
    "R&amp;D",
    "a &colon; b",
    "5 &lt; 6",
    "&#91;x&#93;(javascript:alert(1))",
    "[x](https://example.org/?a=1&amp;b=2)",
    "&#x60;",
    "x &NewLine; y",
    "&Tab;",
    "[R&amp;D](https://example.org)",
    # numeric references without the ';' (python-markdown completes them: audit OBS-1)
    "&#106",
    "&#x6a",
    "&#X6A",
    "a &#58 b",
    "a &#x202e b",
    "x&#0",
    "[a](https://e.example/&#106)",
    "[a](https://e.example/?q=&#x6a)",
    "[&#106](https://example.org)",
    # control and format characters (zero-width, bidi, soft hyphen, BOM)
    "a\u200bb",
    "x\u2060y",
    "\ufeffx",
    "a\u202eb",
    "a\u00adb",
    "a\x01b",
    "a\tb",
]

ALLOW_LIST_ACCEPTED = [
    "ssh key, sudo via vault",
    "RAM > 16 GB",
    "R&D",
    "A & B",
    "a ; b & c",
    "a &# b",
    "x &#x y",
    "a &; b",
    "&colon",
    "[a](https://example.org/x?a=1&b=2&#frag)",
    "a | b \\ c",
    "16\u00a0GB",
    "Ünïcödé text: ok (yes) - 50 %",
    "x: y",
    "> quoted",
    "1. item",
    "- item",
    "## omega nodes",
    "[docs](https://example.org/x?a=1)",
    "[docs](https://example.org/x?a=1&b=2)",
    "[mail](mailto:a@b.c)",
    "[mail](mailto:owner@example.org)",
    "[x](HTTPS://example.org)",
    "[x](Https://example.org)",
    "[m](MAILTO:owner@example.org)",
    "[m](mAiLtO:owner@example.org)",
    "[x](hTtPs://example.org)",
    "[x](https://ex\u00e4mple.org/\u017f\u0131\u0130/\u00fc)",
    "[m](mailto:\u00fc\u0131@example.org)",
    "[x](http://192.0.2.10:8080/a)",
    "[x](https://example.org/a:b)",
    "[R&D docs](https://example.org)",
    "see [a](https://example.org) and [b](https://example.org/b#frag)",
    "## omega [docs](HTTPS://example.org/omega)",
    "[a](https://example.org)[b](https://example.org/b)",
    # bare text a viewer may auto-link is plain text: the rule does not judge it (docs/api.md, audit OBS-2)
    "obsidian://open?vault=v",
    "see www.example.org",
    "//evil.example/x",
    "ftp://example.org/x",
    "https://example.org/x",
]


def _refused(kind: str, value: str) -> validate.ValidationError:
    with pytest.raises(validate.ValidationError) as exc:
        if kind == "markdown_cell":
            validate.check_api_markdown_cell(value)
        else:
            validate.refuse_active_markdown(kind, value)
    return exc.value


@pytest.mark.parametrize("value", ALLOW_LIST_REFUSED)
def test_allow_list_refuses_everything_but_plain_text_and_exact_links(value):
    """I14 cycle 6 (owner decision): every reproducer of audit cycles 1-5 and review r23 is refused as a vault
    cell, as a group heading / intro line / column and inside a joined intro; the reason is fixed text that
    explains the allowed form and never holds the value."""
    for kind in ("markdown_cell", "text"):
        err = _refused(kind, value)
        assert err.kind == kind and value not in str(err) and value not in err.reason
    # the grammar's own reason (a cell's control characters meet check_markdown_cell's line rule first)
    err = _refused("text", value)
    assert "[text](https://...)" in err.reason and "mailto" in err.reason
    with pytest.raises(validate.ValidationError):
        validate.refuse_active_markdown("text", "Example omega nodes.\n" + value + "\nMore text.")


@pytest.mark.parametrize("value", ALLOW_LIST_ACCEPTED)
def test_allow_list_accepts_plain_text_and_exact_links(value):
    assert validate.check_api_markdown_cell(value) == value
    assert validate.refuse_active_markdown("text", value) == value
    joined = "Example omega nodes.\n" + value + "\nSee [notes](https://example.org/x)."
    assert validate.refuse_active_markdown("text", joined) == joined


@pytest.mark.parametrize(
    "text",
    [
        "Example omega nodes, see [x](\njavascript:alert(1))",
        "see [x](\n  obsidian://open?vault=v)",
        "[omega\nnodes]: javascript:alert(1)\nsee [omega nodes]",
        "[omega\nnodes]:\nhttps://example.org",
        "see [x]\n(javascript:alert(1))",
        "see [x](https://example.org\n)",
    ],
)
def test_allow_list_a_link_never_spans_lines(text):
    """The joined intro is judged line by line: a link (text and target) lies on one line."""
    err = _refused("text", text)
    assert "javascript" not in err.reason and "[text](https://...)" in err.reason


@pytest.mark.parametrize(
    ("value", "words"),
    [
        ("see [x](javascript:alert(1))", ["'['", "']'"]),
        ("use `ssh -p 22`", ["'`'"]),
        ("a < b", ["'<'"]),
        ("x {: y}", ["'{'"]),
        ("R&amp;D", ["&name;", "&#n;", "&#xh;"]),
        ("a &#58 b", ["&#n;", "&#xh;", "also without ';'"]),
        ("![x](https://example.org/p.png)", ["image"]),
        ("a\u200bb", ["control or format character"]),
    ],
)
def test_allow_list_reasons_name_the_broken_part_of_the_rule(value, words):
    err = _refused("text", value)
    for word in words:
        assert word in err.reason, (word, err.reason)
    assert value not in err.reason


def test_allow_list_has_an_input_cap():
    """The grammar refuses an over-long input with a fixed reason before scanning it."""
    cap = validate.MARKDOWN_TEXT_MAX
    text = "a" * (cap + 1)
    err = _refused("text", text)
    assert str(cap) in err.reason and "[text](https://...)" in err.reason
    ok = ("[x](https://example.org) a\n" * (cap // 40))[:-1]
    assert validate.refuse_active_markdown("text", ok) == ok


def test_allow_list_applies_to_api_writes_only():
    """check_markdown_cell (the import rule) is unchanged: owner-written cells keep backticks, '<', relative
    links and character references."""
    for value in ("use `ssh -p 22`", "a < b", "[n](Server-Groups.md#media)", "R&amp;D", "[a]: x"):
        assert validate.check_markdown_cell(value) == value
