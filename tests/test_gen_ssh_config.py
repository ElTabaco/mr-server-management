"""T27: SSH config generator (plan 0 fact 3, 1.5, 2.1 T27): header slot + SSH_GUARD_BLOCK (always) + defaults
slot + group blocks + host blocks; invariants (first directive = the guard's Match exec, no ProxyCommand,
Match or Include outside the guard), re-parse equal, then atomic write. Every path is under tmp_path.

`ssh -G` runs through run_tool kind `ssh` (argv exactly ssh -G -F <tmp config> <alias>; it never connects).
The guard PATH is rewritten to a tmp stub in both configs (coder note c4-e4), so no live file is executed.
"""

import copy
import json
import logging
import shutil
from pathlib import Path

import pytest
from subproc import run_tool

from msm_inventory.generators import RenderError
from msm_inventory.generators.ssh_config import render_ssh_config, write_ssh_config
from msm_inventory.generators.ssh_guard import GUARD_PATH, SSH_GUARD_BLOCK, SSH_GUARD_DIRECTIVES
from msm_inventory.parsers import ssh_config as parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
GOLDEN = (FIX / "ssh_config").read_text(encoding="utf-8")
CORPUS = json.loads((Path(__file__).resolve().parent / "data" / "malicious_corpus.json").read_text("utf-8"))
log = logging.getLogger(__name__)


def _snap() -> dict:
    return copy.deepcopy(EXPECTED)


def _host(snap, name) -> dict:
    return next(h for h in snap["hosts"] if h["name"] == name)


# ---------------------------------------------------------------- render


def test_render_of_the_expected_snapshot_is_byte_equal_to_the_fixture():
    assert render_ssh_config(EXPECTED) == GOLDEN


def test_an_empty_snapshot_renders_the_header_and_the_guard_only():
    header = [t for t in EXPECTED["artifact_texts"] if (t["artifact"], t["slot"]) == ("ssh_config", "header")]
    empty = {"format": EXPECTED["format"], "settings": EXPECTED["settings"], "groups": [], "hosts": []}
    assert render_ssh_config(empty | {"artifact_texts": []}) == "\n".join(SSH_GUARD_DIRECTIVES) + "\n"
    text = render_ssh_config(empty | {"artifact_texts": header})  # B16-D1: the real form, no blank line
    assert text == header[0]["body"] + "\n" + "\n".join(SSH_GUARD_DIRECTIVES) + "\n"


def test_the_guard_is_always_the_first_directive():
    text = render_ssh_config(EXPECTED)
    first = next(line for line in text.split("\n") if line and not line.startswith("#"))
    assert first == SSH_GUARD_BLOCK[2]


def _inject(snap: dict, kind: str, value: str) -> bool:
    alpha = _host(snap, "mr-alpha-server")
    entry = alpha["artifacts"]["ssh_config"]
    if kind in ("host_name", "alias", "ssh_pattern"):
        entry["names"] = [*entry["names"], value]
    elif kind == "group_name":
        snap["groups"][0]["name"] = value
        for h in snap["hosts"]:
            if h["group"] == "cluster":
                h["group"] = value
    elif kind == "comment":
        snap["groups"][0]["ssh_comment"] = [*snap["groups"][0]["ssh_comment"], value]
    elif kind == "text":
        entry["comment_before"] = [*entry["comment_before"], "# " + value]
    elif kind == "ssh_keyword":
        alpha["ssh_options"] = [*alpha["ssh_options"], [value, "yes"]]
    elif kind.startswith("ssh_option."):
        alpha["ssh_options"] = [*alpha["ssh_options"], [kind.split(".", 1)[1], value]]
    else:
        return False
    return True


MALICIOUS = [
    e for e in CORPUS["entries"] if e["expect"] == "reject" and _inject(_snap(), e["kind"], e["value"])
]


@pytest.mark.parametrize("entry", MALICIOUS, ids=lambda e: f"{e['kind']}:{e['payload']}")
def test_every_malicious_value_fed_directly_is_a_render_error(entry):
    snap = _snap()
    _inject(snap, entry["kind"], entry["value"])
    with pytest.raises(RenderError):
        render_ssh_config(snap)


def test_the_malicious_corpus_reaches_every_rendered_kind():
    kinds = {e["kind"] for e in MALICIOUS}
    assert {"host_name", "alias", "group_name", "comment", "ssh_pattern", "ssh_keyword"} <= kinds
    assert len([k for k in kinds if k.startswith("ssh_option.")]) >= 5


@pytest.mark.parametrize(
    ("slot", "body"),
    [
        ("header", "# ok\nProxyCommand /bin/sh"),
        ("header", "Match all"),
        ("defaults", "Host *\n    ProxyCommand /bin/sh -c id"),
        ("defaults", "Host *\n    User svcuser\nMatch all"),
        ("defaults", "Host *\nInclude /tmp/x"),
        ("defaults", "Host mr-alpha\n    User svcuser"),
    ],
)
def test_a_slot_that_could_add_a_directive_is_a_render_error(slot, body):
    snap = _snap()
    for t in snap["artifact_texts"]:
        if (t["artifact"], t["slot"]) == ("ssh_config", slot):
            t["body"] = body
    with pytest.raises(RenderError):
        render_ssh_config(snap)


def test_a_wildcard_host_pattern_outside_the_defaults_is_a_render_error():
    snap = _snap()
    _host(snap, "mr-gamma-nas")["artifacts"]["ssh_config"]["names"] = ["*"]
    with pytest.raises(RenderError):
        render_ssh_config(snap)


def test_a_host_in_an_unknown_group_is_a_render_error():
    snap = _snap()
    _host(snap, "mr-gamma-nas")["group"] = "nowhere"
    with pytest.raises(RenderError):
        render_ssh_config(snap)


# ---------------------------------------------------------------- write


def test_write_is_atomic_and_a_refusal_leaves_the_file_unchanged(tmp_path):
    target = tmp_path / "ssh" / "config"
    target.parent.mkdir()
    assert write_ssh_config(target, _snap(), state_dir=tmp_path / "state") == "written"
    assert target.read_text(encoding="utf-8") == GOLDEN
    assert write_ssh_config(target, _snap(), state_dir=tmp_path / "state") == "unchanged"
    snap = _snap()
    _host(snap, "mr-gamma-nas")["ssh_options"].append(["ProxyCommand", "/bin/sh"])
    with pytest.raises(RenderError):
        write_ssh_config(target, snap, state_dir=tmp_path / "state")
    assert target.read_text(encoding="utf-8") == GOLDEN


def test_the_output_reparses_to_the_snapshot_structure():
    cfg = parser.parse(render_ssh_config(EXPECTED))
    hosts = {h.names[0]: h for h in cfg.hosts}
    for h in EXPECTED["hosts"]:
        entry = h["artifacts"].get("ssh_config")
        if entry is None:
            assert h["name"] not in hosts
            continue
        assert hosts[h["name"]].names == entry["names"] and hosts[h["name"]].options == h["ssh_options"]


# ---------------------------------------------------------------- ssh -G (OpenSSH's own view)


def test_ssh_G_per_alias_is_equal_for_generated_and_fixture(tmp_path):  # noqa: N802
    if shutil.which("ssh") is None:
        log.warning("ssh not installed: the ssh -G comparison is skipped (T27 acceptance allows this)")
        pytest.skip("ssh missing")
    stub = tmp_path / "server-lock-stub"
    stub.write_text("#!/bin/sh\nexit 0\n", encoding="utf-8")
    stub.chmod(0o700)
    configs = {}
    for label, text in (("generated", render_ssh_config(EXPECTED)), ("fixture", GOLDEN)):
        assert GUARD_PATH in text
        path = tmp_path / f"{label}.conf"
        path.write_text(text.replace(GUARD_PATH, str(stub)), encoding="utf-8")
        path.chmod(0o600)
        configs[label] = path
    aliases = [
        n for h in EXPECTED["hosts"] for n in (h["artifacts"].get("ssh_config") or {}).get("names", [])
    ]
    assert len(aliases) >= 10
    for alias in aliases:
        out = {}
        for label, path in configs.items():
            res = run_tool("ssh", ["ssh", "-G", "-F", str(path), alias], {}, tmp_path)
            assert res.returncode == 0, res.stderr
            out[label] = res.stdout
        assert out["generated"] == out["fixture"], alias
        assert "proxycommand" not in out["generated"].lower(), alias  # the stub exits 0: not blocked


# ---------------------------------------------------------------- each defence layer on its own


def test_validation_refuses_before_the_invariants_and_the_reparse_run(monkeypatch):
    from msm_inventory.generators import ssh_config as gen

    def unreachable(*_a):
        raise AssertionError("a later layer was reached")

    monkeypatch.setattr(gen, "_check_invariants", unreachable)
    monkeypatch.setattr(gen.parser, "parse", unreachable)
    for kind, value in (("ssh_option.User", "x\n    ProxyCommand /bin/sh"), ("ssh_keyword", "ProxyCommand")):
        snap = _snap()
        _inject(snap, kind, value)
        with pytest.raises(RenderError):
            render_ssh_config(snap)


@pytest.mark.parametrize(
    "extra",
    [
        ["    ProxyCommand /bin/sh"],
        ["Match all"],
        ["Include /x"],
        ["    LocalCommand id"],
        ["  User x"],
        ["x"],
    ],
)
def test_the_invariants_refuse_any_directive_outside_the_guard(extra):
    from msm_inventory.generators import ssh_config as gen

    lines = [*SSH_GUARD_DIRECTIVES, "", "Host *", "    User svcuser", *extra]
    with pytest.raises(RenderError):
        gen._check_invariants(lines, 0)
    gen._check_invariants([*SSH_GUARD_DIRECTIVES, "", "Host *", "    User svcuser"], 0)
    with pytest.raises(RenderError):  # the guard is not the first directive
        gen._check_invariants(["Host *", "    User svcuser", "", *SSH_GUARD_DIRECTIVES], 3)


@pytest.mark.parametrize(
    ("pattern", "comment", "renders"),
    [
        ("abc-", "# abc- note", True),
        ("abc.", "# abc. box", True),
        ("abc-", "# abc-x", False),
        ("abc.", "# abc.x note", False),
    ],
)
def test_a_dash_or_dot_pattern_comment_renders_only_when_it_names_the_pattern(pattern, comment, renders):
    """I14:r11 (c): through the generator (render + re-parse): a first line naming a pattern that ends in '-'
    or '.' renders; one where the pattern runs on into a word character does not re-parse -> RenderError."""
    snap = _snap()
    entry = _host(snap, "mr-gamma-nas")["artifacts"]["ssh_config"]
    entry["names"] = ["mr-gamma-nas", pattern]
    entry["comment_before"] = [comment]
    if renders:
        text = render_ssh_config(snap)
        assert f"\n{comment}\nHost mr-gamma-nas {pattern}\n" in text
        host = next(h for g in parser.parse(text).groups for h in g.hosts if h.names[0] == "mr-gamma-nas")
        assert host.comment_before == [comment]
    else:
        with pytest.raises(RenderError):
            render_ssh_config(snap)
