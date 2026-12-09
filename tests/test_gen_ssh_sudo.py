"""T28: ssh-sudo generator (plan 0 fact 4, 1.5, 2.1 T28): only the HOSTS / PASSWORD_LOGIN region of the
template text is replaced; strings are rendered from validated values only (their literal form evaluates back
to the value) and the result is checked with ast (region and whole file) and the T20 parser. Paths: tmp_path.
"""

import ast
import copy
import json
from pathlib import Path

import pytest

from msm_inventory.generators import RenderError
from msm_inventory.generators.ssh_sudo import render_ssh_sudo, write_ssh_sudo
from msm_inventory.parsers import ssh_sudo as parser

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
GOLDEN = (FIX / "ssh-sudo").read_text(encoding="utf-8")
CORPUS = json.loads((Path(__file__).resolve().parent / "data" / "malicious_corpus.json").read_text("utf-8"))


def _snap() -> dict:
    return copy.deepcopy(EXPECTED)


def _host(snap, name) -> dict:
    return next(h for h in snap["hosts"] if h["name"] == name)


def test_render_into_the_fixture_template_is_byte_equal():
    assert render_ssh_sudo(GOLDEN, EXPECTED) == GOLDEN


def test_text_outside_the_region_is_byte_identical():
    old = parser.parse(GOLDEN)
    template = "#!/usr/bin/env python3\n# OWN PREFIX \\ ' \"\nimport os\n\n" + GOLDEN[old.start : old.end]
    template += "\n\n# own suffix\nX = 1\n"
    snap = _snap()
    _host(snap, "mr-gamma-nas")["artifacts"]["ssh_sudo"] = {
        "sort_order": 15,
        "names": ["mr-gamma-nas", "192.0.2.30"],
        "comment_before": [],
    }
    _host(snap, "mr-gamma-nas")["access"][0]["sudo_secret_ref"] = "MR_GAMMA_SUDO_PASSWORD"
    out = render_ssh_sudo(template, snap)
    new = parser.parse(out)
    assert out[: new.start] == template[: template.index("HOSTS = {")]
    assert out[new.end :] == "\n\n# own suffix\nX = 1\n"
    assert [e.secret_name for e in new.entries][:2] == ["MR_ALPHA_SUDO_PASSWORD", "MR_GAMMA_SUDO_PASSWORD"]


def test_the_region_evaluates_back_to_the_snapshot_values():
    region = GOLDEN[parser.parse(GOLDEN).start : parser.parse(GOLDEN).end]
    tree = ast.parse(region)
    values = {t.targets[0].id: ast.literal_eval(t.value) for t in tree.body}
    want = {
        a["sudo_secret_ref"]: tuple(h["artifacts"]["ssh_sudo"]["names"])
        for h in EXPECTED["hosts"]
        for a in h["access"]
        if a["sudo_secret_ref"]
    }
    assert values["HOSTS"] == want
    assert values["PASSWORD_LOGIN"] == {"MR_DELTA_SSH_PASSWORD"}
    assert render_ssh_sudo(GOLDEN, EXPECTED)[parser.parse(GOLDEN).start :].startswith(region)


def test_no_password_login_renders_set_and_no_entries_renders_an_empty_dict():
    snap = _snap()
    for h in snap["hosts"]:
        for a in h["access"]:
            a["password_login"] = False
    assert "PASSWORD_LOGIN = set()\n" in render_ssh_sudo(GOLDEN, snap)
    for h in snap["hosts"]:
        h["artifacts"].pop("ssh_sudo", None)
    out = render_ssh_sudo(GOLDEN, snap)
    assert "HOSTS = {\n}\n" in out and parser.parse(out).entries == []


PAYLOADS = [
    ("name", 'mr-alpha"), __import__("os").system("id"), ("x'),
    ("name", "mr-alpha'"),
    ("name", "mr-alpha\\"),
    ("name", 'mr-alpha\n    "X": ("a", "b"),'),
    ("secret", 'MR_X": (__import__("os"),), "Y'),
    ("secret", "MR_X\\"),
    ("secret", "MR_X\nimport os"),
    ("comment", "# ok\nimport os"),
    ("comment", "__import__('os')"),
    ("slot", "# ok\nimport os"),
    ("slot", "import os"),
]


def _inject(snap: dict, where: str, value: str) -> None:
    alpha = _host(snap, "mr-alpha-server")
    entry = alpha["artifacts"]["ssh_sudo"]
    if where == "name":
        entry["names"] = [entry["names"][0], value]
    elif where == "secret":
        alpha["access"][0]["sudo_secret_ref"] = value
    elif where == "comment":
        entry["comment_before"] = [value]
    else:
        for t in snap["artifact_texts"]:
            if (t["artifact"], t["slot"]) == ("ssh_sudo", "password_login_comment"):
                t["body"] = value


@pytest.mark.parametrize(("where", "value"), PAYLOADS)
def test_quote_backslash_newline_and_import_payloads_are_render_errors(where, value):
    snap = _snap()
    _inject(snap, where, value)
    with pytest.raises(RenderError):
        render_ssh_sudo(GOLDEN, snap)


KIND_TO_WHERE = {
    "secret_name": "secret",
    "ssh_pattern": "name",
    "host_name": "name",
    "alias": "name",
    "comment": "comment",
}
MALICIOUS = [e for e in CORPUS["entries"] if e["expect"] == "reject" and e["kind"] in KIND_TO_WHERE]


@pytest.mark.parametrize("entry", MALICIOUS, ids=lambda e: f"{e['kind']}:{e['payload']}")
def test_every_malicious_corpus_value_is_a_render_error(entry):
    snap = _snap()
    _inject(snap, KIND_TO_WHERE[entry["kind"]], entry["value"])
    with pytest.raises(RenderError):
        render_ssh_sudo(GOLDEN, snap)


def test_an_entry_needs_two_or_three_names_and_a_sudo_secret_name():
    for names in (["mr-alpha-server"], ["mr-alpha-server", "mr-alpha", "192.0.2.10", "alpha-x"]):
        snap = _snap()
        _host(snap, "mr-alpha-server")["artifacts"]["ssh_sudo"]["names"] = names
        with pytest.raises(RenderError):
            render_ssh_sudo(GOLDEN, snap)
    snap = _snap()
    _host(snap, "mr-alpha-server")["access"][0]["sudo_secret_ref"] = None
    with pytest.raises(RenderError):
        render_ssh_sudo(GOLDEN, snap)


def test_a_template_without_the_region_is_a_render_error():
    with pytest.raises(RenderError):
        render_ssh_sudo("import sys\n", EXPECTED)


def test_write_uses_the_current_file_as_template_and_refusals_change_nothing(tmp_path):
    target = tmp_path / "ssh-sudo"
    target.write_text(GOLDEN, encoding="utf-8")
    state = tmp_path / "state"
    assert write_ssh_sudo(target, _snap(), state_dir=state) == "unchanged"
    snap = _snap()
    _host(snap, "mr-beta-server")["artifacts"]["ssh_sudo"]["comment_before"] = ["# compute (renamed)"]
    assert write_ssh_sudo(target, snap, state_dir=state) == "written"
    assert "    # compute (renamed)\n" in target.read_text(encoding="utf-8")
    before = target.read_text(encoding="utf-8")
    bad = _snap()
    _inject(bad, "name", "mr-alpha\\")
    with pytest.raises(RenderError):
        write_ssh_sudo(target, bad, state_dir=state)
    assert target.read_text(encoding="utf-8") == before
    with pytest.raises(RenderError):
        write_ssh_sudo(tmp_path / "absent", _snap(), state_dir=state)


@pytest.mark.parametrize(("where", "value"), [p for p in PAYLOADS if p[0] in ("name", "secret")])
def test_validation_and_literal_check_refuse_before_any_reparse(monkeypatch, where, value):
    """Each layer on its own: the payload is refused before ast/parser re-checks run."""
    from msm_inventory.generators import ssh_sudo as gen

    def unreachable(*_a):
        raise AssertionError("a later layer was reached")

    monkeypatch.setattr(gen, "_verify_region", unreachable)
    snap = _snap()
    _inject(snap, where, value)
    with pytest.raises(RenderError):
        render_ssh_sudo(GOLDEN, snap)
    with pytest.raises(RenderError):
        gen._lit(value)


# ---------------------------------------------------------------- B10:u1


def test_a_crlf_target_is_refused_not_rewritten_as_lf(tmp_path):
    target = tmp_path / "ssh-sudo"
    target.write_bytes(GOLDEN.replace("\n", "\r\n").encode("utf-8"))
    before = target.read_bytes()
    with pytest.raises(RenderError):
        write_ssh_sudo(target, _snap(), state_dir=tmp_path / "state")
    assert target.read_bytes() == before


def test_a_target_edited_during_the_render_is_not_overwritten(tmp_path, monkeypatch):
    from msm_inventory.generators import ssh_sudo as gen

    target = tmp_path / "ssh-sudo"
    target.write_text(GOLDEN, encoding="utf-8")
    real = gen.render_ssh_sudo

    def render_and_edit(template, snapshot):
        out = real(template, snapshot)
        target.write_text(GOLDEN + "# edited meanwhile\n", encoding="utf-8")
        return out

    monkeypatch.setattr(gen, "render_ssh_sudo", render_and_edit)
    snap = _snap()
    _host(snap, "mr-beta-server")["artifacts"]["ssh_sudo"]["comment_before"] = ["# compute (renamed)"]
    with pytest.raises(RenderError, match="changed"):
        write_ssh_sudo(target, snap, state_dir=tmp_path / "state")
    assert target.read_text(encoding="utf-8").endswith("# edited meanwhile\n")
