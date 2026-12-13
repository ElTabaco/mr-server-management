"""T19: SSH config parser + generators/ssh_guard.SSH_GUARD_BLOCK (plan 0 fact 3, 1.5, c3-e1).

Expectations come from tests/fixtures/synthetic/dataset.json (c2-a2). B16-D1: the fixture carries the REAL
guard form - the header comment lines directly followed by the two guard directives (no blank line, no guard
comment lines); SSH_GUARD_DIRECTIVES are those two lines.
"""

import json
from pathlib import Path

import pytest

from msm_inventory.generators.ssh_guard import SSH_GUARD_BLOCK, SSH_GUARD_DIRECTIVES
from msm_inventory.parsers import ParseError, ssh_config

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
TEXT = (FIX / "ssh_config").read_text(encoding="utf-8")
SSH_HOSTS = [h for h in DATASET["hosts"] if "ssh_config" in h["artifacts"]]


def _replace(old: str, new: str) -> str:
    assert old in TEXT
    return TEXT.replace(old, new, 1)


def _line_no(text: str, needle: str) -> int:
    return next(i for i, line in enumerate(text.split("\n"), 1) if line == needle)


# ---------------------------------------------------------------- guard constant


def test_guard_block_blocks_only_on_exit_3_and_proxies_to_bin_false():
    assert (
        SSH_GUARD_BLOCK[-2]
        == 'Match exec "/opt/data/bin/server-lock check %n -q >/dev/null 2>&1; [ \\"$?\\" = 3 ]"'
    )
    assert SSH_GUARD_BLOCK[-1] == "    ProxyCommand /bin/false"
    assert all(line.startswith("# ") for line in SSH_GUARD_BLOCK[:-2])
    assert isinstance(SSH_GUARD_BLOCK, tuple)


def test_guard_directives_directly_follow_the_fixture_header():
    """B16-D1: the real form - header paragraph + the two directives, then a blank line."""
    assert SSH_GUARD_BLOCK[2:] == SSH_GUARD_DIRECTIVES
    lines = TEXT.split("\n")
    header = DATASET["texts"]["ssh_config.header"]
    assert lines[: len(header) + 3] == [*header, *SSH_GUARD_DIRECTIVES, ""]
    assert SSH_GUARD_BLOCK[0] not in lines


def test_b16_d1_a_blank_line_between_header_and_guard_is_refused():
    """Not reproducible byte-identically (the generator writes the real form only)."""
    text = _replace(SSH_GUARD_DIRECTIVES[0], "\n" + SSH_GUARD_DIRECTIVES[0])
    with pytest.raises(ParseError, match="guard"):
        ssh_config.parse(text)


def test_b16_d1_the_managed_guard_comment_lines_are_header_comments():
    text = _replace(SSH_GUARD_DIRECTIVES[0], "\n".join([*SSH_GUARD_BLOCK[:2], SSH_GUARD_DIRECTIVES[0]]))
    cfg = ssh_config.parse(text)
    assert cfg.header == [*DATASET["texts"]["ssh_config.header"], *SSH_GUARD_BLOCK[:2]]


def test_b16_d1_a_file_may_start_with_the_guard():
    header = DATASET["texts"]["ssh_config.header"]
    text = TEXT.split("\n", len(header))[len(header)]
    cfg = ssh_config.parse(text)
    assert cfg.header == [] and cfg.defaults == DATASET["texts"]["ssh_config.defaults"]


def test_b16_d1_a_header_without_the_guard_is_refused():
    lines = TEXT.split("\n")
    i = lines.index(SSH_GUARD_DIRECTIVES[0])
    with pytest.raises(ParseError, match="guard"):
        ssh_config.parse("\n".join(lines[:i] + lines[i + 2 :]))


# ---------------------------------------------------------------- parse == dataset


def test_header_and_defaults_match_the_dataset_texts():
    cfg = ssh_config.parse(TEXT)
    assert cfg.header == DATASET["texts"]["ssh_config.header"]
    assert cfg.defaults == DATASET["texts"]["ssh_config.defaults"]


def test_groups_and_their_comments_in_file_order():
    cfg = ssh_config.parse(TEXT)
    groups = sorted(DATASET["groups"], key=lambda g: g["sort_order"])
    assert [g.name for g in cfg.groups] == [g["name"] for g in groups]
    assert [g.comment for g in cfg.groups] == [g["ssh_comment"] for g in groups]


def test_hosts_options_and_comments_match_the_dataset():
    cfg = ssh_config.parse(TEXT)
    for want in SSH_HOSTS:
        group = next(g for g in cfg.groups if g.name == want["group"])
        got = next(h for h in group.hosts if h.names[0] == want["name"])
        art = want["artifacts"]["ssh_config"]
        assert got.names == art["names"]
        assert got.comment_before == art["comment_before"]
        assert got.options == want["ssh_options"]
    assert sorted(h.names[0] for h in cfg.hosts) == sorted(h["name"] for h in SSH_HOSTS)


def test_host_order_within_a_group_follows_the_dataset_sort_order():
    cfg = ssh_config.parse(TEXT)
    for group in cfg.groups:
        want = sorted(
            (h for h in SSH_HOSTS if h["group"] == group.name),
            key=lambda h: h["artifacts"]["ssh_config"]["sort_order"],
        )
        assert [h.names[0] for h in group.hosts] == [h["name"] for h in want]


def test_empty_group_keeps_its_comment_and_has_no_hosts():
    spare = next(g for g in ssh_config.parse(TEXT).groups if g.name == "spare")
    assert spare.hosts == [] and spare.comment == next(
        g["ssh_comment"] for g in DATASET["groups"] if g["name"] == "spare"
    )


# ---------------------------------------------------------------- comment split rule


def test_host_comment_starts_at_the_first_line_naming_the_host_or_an_alias():
    text = _replace(
        "# cluster workloads only\n\n# mr-alpha-server:", "# cluster workloads only\n# mr-alpha-server:"
    )
    cfg = ssh_config.parse(text)
    cluster = cfg.groups[0]
    assert cluster.comment == DATASET["groups"][0]["ssh_comment"]
    assert cluster.hosts[0].comment_before == DATASET["hosts"][0]["artifacts"]["ssh_config"]["comment_before"]
    text = _replace("# mr-alpha-server: example", "# mr-alpha: example")  # an alias counts too
    assert ssh_config.parse(text).groups[0].hosts[0].comment_before == [
        "# mr-alpha: example cluster control node"
    ]


def test_unattributable_comment_before_a_later_host_fails_closed():
    text = _replace("\nHost mr-gamma-nas\n", "\n# stray note\nHost mr-gamma-nas\n")
    with pytest.raises(ParseError) as exc:
        ssh_config.parse(text)
    assert exc.value.line_no == _line_no(text, "# stray note")


# ---------------------------------------------------------------- fail closed


@pytest.mark.parametrize(
    ("old", "new", "needle"),
    [
        ("    HostName 192.0.2.30", "  HostName 192.0.2.30", "  HostName 192.0.2.30"),
        ("    HostName 192.0.2.30", "     HostName 192.0.2.30", "     HostName 192.0.2.30"),
        ("    HostName 192.0.2.30", "\tHostName 192.0.2.30", "\tHostName 192.0.2.30"),
        ("    User nasuser", "    ProxyCommand nc %h 22", "    ProxyCommand nc %h 22"),
        ("    User nasuser", "    User bad user", "    User bad user"),
        ("    User nasuser", "    User", "    User"),
        ("Host mr-gamma-nas", "Host mr-gamma-nas *", "Host mr-gamma-nas *"),
        ("Host mr-gamma-nas", "Match all", "Match all"),
        ("    IdentitiesOnly yes", "    LocalCommand id", "    LocalCommand id"),
    ],
)
def test_bad_lines_raise_parse_error_with_the_line_number(old, new, needle):
    text = _replace(old, new)
    with pytest.raises(ParseError) as exc:
        ssh_config.parse(text)
    assert exc.value.line_no == _line_no(text, needle)


def test_host_outside_a_group_fails_closed():
    text = _replace("Host *\n", "Host mr-stray\n    User svcuser\n\nHost *\n")
    with pytest.raises(ParseError) as exc:
        ssh_config.parse(text)
    assert exc.value.line_no == _line_no(text, "Host mr-stray")


def test_missing_guard_fails_closed():
    lines = TEXT.split("\n")
    i = lines.index(SSH_GUARD_DIRECTIVES[0])
    text = "\n".join(lines[:i] + lines[i + len(SSH_GUARD_DIRECTIVES) + 1 :])
    with pytest.raises(ParseError, match="guard"):
        ssh_config.parse(text)


@pytest.mark.parametrize("index", range(len(SSH_GUARD_DIRECTIVES)))
def test_altered_guard_line_fails_closed(index):
    line = SSH_GUARD_DIRECTIVES[index]
    altered = line.replace("3", "2") if "3" in line else line + " x"
    text = _replace(line, altered)
    with pytest.raises(ParseError, match="guard") as exc:
        ssh_config.parse(text)
    assert exc.value.line_no == _line_no(TEXT, SSH_GUARD_DIRECTIVES[0]) + index


def test_second_guard_or_match_block_later_fails_closed():
    text = TEXT + "\n" + "\n".join(SSH_GUARD_DIRECTIVES) + "\n"
    with pytest.raises(ParseError):
        ssh_config.parse(text)


def test_duplicate_group_and_double_blank_lines_fail_closed():
    with pytest.raises(ParseError):
        ssh_config.parse(TEXT + "\n# ===== GROUP: cluster =====\n# again\n")
    with pytest.raises(ParseError):
        ssh_config.parse(_replace("\nHost mr-gamma-nas\n", "\n\nHost mr-gamma-nas\n"))


def test_parse_error_never_echoes_the_value():
    planted = "zz-planted-ssh-value"
    with pytest.raises(ParseError) as exc:
        ssh_config.parse(_replace("    User nasuser", f"    User {planted}!"))
    assert planted not in str(exc.value)


# ------------------------------ B4B5 rework (r6 blank-line layout, r13 line no)


def _group(cfg, name):
    return next(g for g in cfg.groups if g.name == name)


def test_blank_line_after_the_group_comment_is_recorded():
    with_blank = ssh_config.parse(TEXT)
    without = ssh_config.parse(_replace("# cluster workloads only\n\n", "# cluster workloads only\n"))
    assert _group(with_blank, "cluster").blank_after_comment is True
    assert _group(without, "cluster").blank_after_comment is False
    assert (
        _group(without, "cluster").hosts[0].comment_before
        == _group(with_blank, "cluster").hosts[0].comment_before
    )


def test_a_trailing_blank_line_at_eof_fails_closed():
    with pytest.raises(ParseError) as exc:
        ssh_config.parse(TEXT + "\n")
    assert exc.value.line_no == TEXT.count("\n") + 1


def test_duplicate_group_block_names_its_header_line():
    first = TEXT.index("# ===== GROUP: cluster =====")
    block_end = TEXT.index("# ===== GROUP:", first + 1)
    text = TEXT + "\n" + TEXT[first:block_end].rstrip("\n") + "\n"
    with pytest.raises(ParseError) as exc:
        ssh_config.parse(text)
    assert exc.value.line_no == TEXT.count("\n") + 2


@pytest.mark.parametrize(
    ("pattern", "comment"),
    [("abc-", "# abc- note"), ("abc.", "# abc. box"), ("abc-", "# abc-"), ("abc.", "# abc.: x")],
)
def test_a_host_comment_naming_a_pattern_that_ends_in_dash_or_dot_is_the_hosts(pattern, comment):
    """I14:r11 (c): the split rule through the parser - a pattern ending in '-' or '.' followed by the end or
    a non-word character starts the host's comment (a regex word boundary would say the opposite)."""
    text = _replace("\nHost mr-gamma-nas\n", f"\n{comment}\nHost mr-gamma-nas {pattern}\n")
    host = next(h for g in ssh_config.parse(text).groups for h in g.hosts if h.names[0] == "mr-gamma-nas")
    assert host.names == ["mr-gamma-nas", pattern] and host.comment_before == [comment]


@pytest.mark.parametrize(("pattern", "comment"), [("abc-", "# abc-x"), ("abc.", "# abc.x note")])
def test_a_comment_where_the_dash_or_dot_pattern_runs_on_is_not_the_hosts(pattern, comment):
    """I14:r11 (c): '# abc-x' does not name 'abc-' - after a host block it is unattributable (fail closed)."""
    text = _replace("\nHost mr-gamma-nas\n", f"\n{comment}\nHost mr-gamma-nas {pattern}\n")
    with pytest.raises(ParseError) as exc:
        ssh_config.parse(text)
    assert exc.value.line_no == _line_no(text, comment)
