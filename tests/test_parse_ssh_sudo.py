"""T20: ssh-sudo HOSTS / PASSWORD_LOGIN region parser (plan 0 fact 4, 1.3, 1.5).

Expectations come from tests/fixtures/synthetic/dataset.json (c2-a2).
"""

import json
from pathlib import Path

import pytest

from msm_inventory.parsers import ParseError, ssh_sudo

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
TEXT = (FIX / "ssh-sudo").read_text(encoding="utf-8")
SUDO_HOSTS = sorted(
    (h for h in DATASET["hosts"] if "ssh_sudo" in h["artifacts"]),
    key=lambda h: h["artifacts"]["ssh_sudo"]["sort_order"],
)


def _ssh_access(host):
    return next(a for a in host["access"] if a["protocol"] == "ssh")


def _replace(old: str, new: str) -> str:
    assert old in TEXT
    return TEXT.replace(old, new, 1)


def _line_no(text: str, needle: str) -> int:
    return next(i for i, line in enumerate(text.split("\n"), 1) if needle in line)


def test_entries_secret_names_names_and_comments_in_order():
    parsed = ssh_sudo.parse(TEXT)
    assert [e.secret_name for e in parsed.entries] == [_ssh_access(h)["sudo_secret_ref"] for h in SUDO_HOSTS]
    assert [e.names for e in parsed.entries] == [h["artifacts"]["ssh_sudo"]["names"] for h in SUDO_HOSTS]
    assert [e.comment_before for e in parsed.entries] == [
        h["artifacts"]["ssh_sudo"]["comment_before"] for h in SUDO_HOSTS
    ]


def test_password_login_flags_order_and_comment():
    parsed = ssh_sudo.parse(TEXT)
    assert [e.password_login for e in parsed.entries] == [
        _ssh_access(h)["password_login"] for h in SUDO_HOSTS
    ]
    assert parsed.password_login == [
        _ssh_access(h)["sudo_secret_ref"] for h in SUDO_HOSTS if _ssh_access(h)["password_login"]
    ]
    assert parsed.password_login_comment == DATASET["texts"]["ssh_sudo.password_login_comment"]


def test_region_offsets_and_the_verbatim_rest():
    parsed = ssh_sudo.parse(TEXT)
    start = TEXT.index("HOSTS = {")
    end = TEXT.index("\n", TEXT.index("PASSWORD_LOGIN = {")) + 1
    assert (parsed.start, parsed.end) == (start, end)
    assert parsed.prefix == TEXT[:start] and parsed.suffix == TEXT[end:]
    assert parsed.prefix + TEXT[start:end] + parsed.suffix == TEXT
    assert (parsed.start_line, parsed.end_line) == (
        _line_no(TEXT, "HOSTS = {"),
        _line_no(TEXT, "PASSWORD_LOGIN = {"),
    )


def test_password_login_order_comes_from_tokens_not_set_iteration():
    names = [e.secret_name for e in ssh_sudo.parse(TEXT).entries]
    line = "PASSWORD_LOGIN = {" + ", ".join(f'"{n}"' for n in reversed(names)) + "}"
    parsed = ssh_sudo.parse(_replace('PASSWORD_LOGIN = {"MR_DELTA_SSH_PASSWORD"}', line))
    assert parsed.password_login == list(reversed(names))
    assert all(e.password_login for e in parsed.entries)


def test_empty_password_login_set_and_multiline_set():
    parsed = ssh_sudo.parse(_replace('PASSWORD_LOGIN = {"MR_DELTA_SSH_PASSWORD"}', "PASSWORD_LOGIN = set()"))
    assert parsed.password_login == [] and not any(e.password_login for e in parsed.entries)
    multi = 'PASSWORD_LOGIN = {\n    "MR_DELTA_SSH_PASSWORD",\n    "MR_BETA_SUDO_PASSWORD",\n}'
    parsed = ssh_sudo.parse(_replace('PASSWORD_LOGIN = {"MR_DELTA_SSH_PASSWORD"}', multi))
    assert parsed.password_login == ["MR_DELTA_SSH_PASSWORD", "MR_BETA_SUDO_PASSWORD"]
    assert parsed.suffix == TEXT[TEXT.index("\n", TEXT.index("PASSWORD_LOGIN = {")) + 1 :]


@pytest.mark.parametrize(
    "extra",
    [
        '\nHOSTS = {\n    "EXAMPLE_SUDO_PASSWORD": ("a", "b"),\n}\n',
        '\nPASSWORD_LOGIN = {"MR_DELTA_SSH_PASSWORD"}\n',
    ],
)
def test_duplicate_region_fails_closed(extra):
    with pytest.raises(ParseError) as exc:
        ssh_sudo.parse(TEXT + extra)
    assert exc.value.line_no == len(TEXT.split("\n")) + 1


def test_missing_region_fails_closed():
    with pytest.raises(ParseError):
        ssh_sudo.parse(TEXT.replace("HOSTS = {", "HOSTZ = {"))
    with pytest.raises(ParseError):
        ssh_sudo.parse(TEXT.replace("PASSWORD_LOGIN = ", "PASSWORD_LOGINS = "))


@pytest.mark.parametrize(
    ("old", "new", "needle"),
    [
        ('("mr-beta-server", "mr-beta")', '("mr-beta-server",)', '"MR_BETA_SUDO_PASSWORD"'),  # 1 name
        ('("mr-beta-server", "mr-beta")', '("a", "b", "c", "d")', '"MR_BETA_SUDO_PASSWORD"'),  # 4 names
        ('("mr-beta-server", "mr-beta")', '["mr-beta-server", "mr-beta"]', '"MR_BETA_SUDO_PASSWORD"'),  # list
        ('("mr-beta-server", "mr-beta")', '("mr-beta-server", __import__("os"))', '"MR_BETA_SUDO_PASSWORD"'),
        ('"MR_BETA_SUDO_PASSWORD":', '"mr_beta_lower":', '"mr_beta_lower"'),  # not a secret NAME
        ('("mr-beta-server", "mr-beta")', '("mr-beta-server", "bad name")', '"MR_BETA_SUDO_PASSWORD"'),
        ('    "MR_BETA_SUDO_PASSWORD"', '  "MR_BETA_SUDO_PASSWORD"', '  "MR_BETA_SUDO_PASSWORD"'),  # indent
        (
            '    "MR_ETA_SUDO_PASSWORD"',
            '    "MR_ALPHA_SUDO_PASSWORD"',
            '"MR_ALPHA_SUDO_PASSWORD": ("mr-eta',
        ),  # dup
        (
            '    "MR_ETA_SUDO_PASSWORD": ("mr-eta-device", "mr-eta", "192.0.2.50"),\n',
            "    # dangling\n",
            "    # lab",
        ),
        (
            'PASSWORD_LOGIN = {"MR_DELTA_SSH_PASSWORD"}',
            'PASSWORD_LOGIN = {"MR_UNKNOWN_PASSWORD"}',
            "PASSWORD_LOGIN = {",
        ),
        ('PASSWORD_LOGIN = {"MR_DELTA_SSH_PASSWORD"}', "PASSWORD_LOGIN = {x}", "PASSWORD_LOGIN = {"),
        ("# Hosts that log in with a password instead of a key\n", "X = 1\n", "X = 1"),
    ],
)
def test_bad_region_lines_raise_parse_error_with_the_line_number(old, new, needle):
    text = _replace(old, new)
    with pytest.raises(ParseError) as exc:
        ssh_sudo.parse(text)
    assert exc.value.line_no == _line_no(text, needle)


def test_blank_line_inside_hosts_and_a_dict_for_password_login_fail_closed():
    text = _replace("    # media\n", "    # media\n\n")
    with pytest.raises(ParseError) as exc:
        ssh_sudo.parse(text)
    assert exc.value.line_no == _line_no(text, "    # media") + 1
    with pytest.raises(ParseError):
        ssh_sudo.parse(_replace('PASSWORD_LOGIN = {"MR_DELTA_SSH_PASSWORD"}', "PASSWORD_LOGIN = {}"))


def test_lookup_like_the_tool():
    parsed = ssh_sudo.parse(TEXT)
    for host in SUDO_HOSTS:
        for name in host["artifacts"]["ssh_sudo"]["names"]:
            assert parsed.secret_name_for(name) == _ssh_access(host)["sudo_secret_ref"]
    assert parsed.secret_name_for("mr-zeta-device") is None


def test_parse_error_never_echoes_the_value():
    planted = "zz-planted-sudo-value"
    with pytest.raises(ParseError) as exc:
        ssh_sudo.parse(_replace('("mr-beta-server", "mr-beta")', f'("mr-beta-server", "{planted} x")'))
    assert planted not in str(exc.value)


# ------------------------------ B4B5 rework (r4 one item per line, r7 canonical)

BETA = '    "MR_BETA_SUDO_PASSWORD": ("mr-beta-server", "mr-beta"),'


@pytest.mark.parametrize(
    "new",
    [
        '    "MR_BETA_SUDO_PASSWORD": ("mr-beta-server", "mr-beta"), "MR_ZETA_SUDO_PASSWORD": ("a-b", "c"),',
        '    "MR_BETA_SUDO_PASSWORD": ("a-b", "c-d"), "MR_BETA_SUDO_PASSWORD": ("mr-beta-server", "x"),',
        "    \"MR_BETA_SUDO_PASSWORD\": ('mr-beta-server', 'mr-beta'),",
        '    "MR_BETA_SUDO_PASSWORD": ("mr-beta-server" ,  "mr-beta" ),',
        '    "MR_BETA_SUDO_PASSWORD": ("mr-beta-" "server", "mr-beta"),',
        '    "MR_BETA_SUDO_\\x50ASSWORD": ("mr-beta-server", "mr-beta"),',
        '    "MR_BETA_SUDO_PASSWORD": ("mr-beta-server", "mr-beta",),',
        '    "MR_BETA_SUDO_PASSWORD": ("mr-beta-server", "mr-beta"),  ',
    ],
)
def test_entry_lines_must_hold_one_canonical_item(new):
    text = _replace(BETA, new)
    with pytest.raises(ParseError) as exc:
        ssh_sudo.parse(text)
    assert exc.value.line_no == _line_no(text, new)
