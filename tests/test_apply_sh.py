"""B18-D1: kubernetes/apply.sh reads the deploy-time values file ONLY from VALUES_FILE.

The public repository never names the owner's NFS directory (plan 0 wins over the example of plan 1.12): there
is no default path, an unset VALUES_FILE stops the script before anything is read or applied (exit 1, the
message names VALUES_FILE and the README section). kubectl is never reached: the test puts no kubectl on PATH
and the script stops first.

B19:r4 (port of the T47 task check into the suite): --print with ci/test-values.yaml (valuesObject ==
the file, render of valuesObject == render of -f), each required key missing/empty -> exit 1 naming it,
a kubectl STUB on PATH (records argv + stdin, never a cluster) proves the order context -> server dry-run
-> apply. B19:l7: a `key: # comment` value is empty; the current kubectl context is printed first.
"""

from __future__ import annotations

import os
import re
import shutil

import pytest
import yaml
from subproc import REPO, run_tool

APPLY = REPO / "kubernetes" / "apply.sh"


TEST_VALUES = REPO / "kubernetes" / "chart" / "ci" / "test-values.yaml"
REQUIRED = [
    "nfs.server",
    "nfs.basePath",
    "service.loadBalancerIP",
    "service.loadBalancerSourceRanges",
    "networkPolicy.lanCidrs",
]
KUBECTL_STUB = """#!/bin/sh
n=$(find "$KUBECTL_LOG" -name '*.argv' | wc -l)
echo "$*" > "$KUBECTL_LOG/$n.argv"
case "$*" in *" -f -"*) cat > "$KUBECTL_LOG/$n.stdin" ;; esac
case "$*" in
    "config current-context") echo stub-context ;;
    *--dry-run=server*) [ "${KUBECTL_STUB_FAIL:-}" = dry-run ] && exit 1 ;;
    diff*) exit "${KUBECTL_STUB_DIFF:-0}" ;;
esac
exit 0
"""


def _copy(tmp):
    """run_tool runs bash scripts from tmp or scripts/ only: run a copy (with application.yaml next to it)."""
    (tmp / "empty-bin").mkdir(exist_ok=True)
    shutil.copy2(APPLY, tmp / "apply.sh")
    shutil.copy2(REPO / "kubernetes" / "application.yaml", tmp / "application.yaml")
    return str(tmp / "apply.sh")


def _stub(tmp):
    stub = tmp / "stub"
    stub.mkdir(exist_ok=True)
    (stub / "kubectl").write_text(KUBECTL_STUB)
    (stub / "kubectl").chmod(0o700)
    (tmp / "log").mkdir(exist_ok=True)
    return {"PATH": f"{stub}:/usr/bin:/bin", "KUBECTL_LOG": str(tmp / "log")}


def _run(tmp, values, *args, **extra):
    env = _env(tmp, VALUES_FILE=str(values), **extra)
    return run_tool("bash", ["bash", _copy(tmp), *args], env, tmp, cwd=tmp)


def _calls(tmp) -> list[str]:
    log = tmp / "log"
    return [(log / f"{i}.argv").read_text().strip() for i in range(len(list(log.glob("*.argv"))))]


def _values_without(tmp, key):
    values = yaml.safe_load(TEST_VALUES.read_text())
    top, sub = key.split(".")
    del values[top][sub]
    out = tmp / "values.yaml"
    out.write_text(yaml.safe_dump(values, default_flow_style=False))
    return out


def _env(tmp, **extra) -> dict:
    return {"PATH": f"{tmp}/empty-bin:/usr/bin:/bin", "HOME": str(tmp), "LC_ALL": "C", **extra}


def test_an_unset_values_file_stops_before_anything_runs(tmp_path):
    res = run_tool("bash", ["bash", _copy(tmp_path), "--print"], _env(tmp_path), tmp_path, cwd=tmp_path)
    assert res.returncode == 1, res.stdout + res.stderr
    assert "VALUES_FILE is required" in res.stderr and "README" in res.stderr
    assert res.stdout == ""


def test_an_empty_values_file_variable_is_refused_too(tmp_path):
    script = _copy(tmp_path)
    res = run_tool(
        "bash", ["bash", script, "--print"], _env(tmp_path, VALUES_FILE=""), tmp_path, cwd=tmp_path
    )
    assert res.returncode == 1 and "VALUES_FILE is required" in res.stderr


def test_the_script_and_the_values_carry_no_default_path():
    text = APPLY.read_text(encoding="utf-8")
    assert re.search(r"VALUES_FILE=\"\$\{VALUES_FILE:-[^}]", text) is None
    for path in (
        APPLY,
        REPO / "kubernetes" / "chart" / "values.yaml",
        REPO / "kubernetes" / "application.yaml",
    ):
        assert "/srv/" + "nfs" not in path.read_text(encoding="utf-8"), os.fspath(path)


def test_print_embeds_the_values_file_as_values_object(tmp_path):
    res = _run(tmp_path, TEST_VALUES, "--print")
    assert res.returncode == 0, res.stderr
    assert "@@VALUES_OBJECT@@" not in res.stdout
    app = yaml.safe_load(res.stdout)
    helm = app["spec"]["source"]["helm"]
    assert helm["valuesObject"] == yaml.safe_load(TEST_VALUES.read_text())
    assert helm["valueFiles"] == ["values.yaml"] and helm["releaseName"] == "mr-server-management"
    assert (app["metadata"]["name"], app["spec"]["destination"]["namespace"]) == (
        "mr-server-management",
        "server-management",
    )


def test_the_values_object_renders_exactly_like_dash_f(tmp_path):
    from test_chart_render import HELM, helm_template  # noqa: PLC0415 - skips/fails like the chart tests

    assert HELM
    res = _run(tmp_path, TEST_VALUES, "--print")
    assert res.returncode == 0, res.stderr
    vo = yaml.safe_load(res.stdout)["spec"]["source"]["helm"]["valuesObject"]
    shutil.copytree(REPO / "kubernetes" / "chart", tmp_path / "chart")
    (tmp_path / "vo.yaml").write_text(yaml.safe_dump(vo))
    by_file = helm_template(tmp_path)
    by_object = helm_template(tmp_path, "-f", "vo.yaml", test_values=False)
    assert by_file.returncode == 0 and by_file.stdout.count("\nkind: ") > 10, by_file.stderr
    assert by_object.stdout == by_file.stdout


@pytest.mark.parametrize("key", REQUIRED)
def test_each_missing_required_key_is_named_and_nothing_printed(tmp_path, key):
    res = _run(tmp_path, _values_without(tmp_path, key), "--print")
    assert res.returncode == 1 and "lacks required non-empty key(s): " in res.stderr
    assert key in res.stderr and res.stdout == ""


@pytest.mark.parametrize(
    "form", ['  server: ""', "  server:", "  server: # set at deploy", "  server:  # later"]
)
def test_an_empty_or_comment_only_value_counts_as_missing(tmp_path, form):
    # B19:l7: `key: # comment` is an empty value in YAML, not the comment text
    text = TEST_VALUES.read_text().splitlines()
    i = next(n for n, line in enumerate(text) if line.startswith("  server: "))
    text[i] = form
    values = tmp_path / "values.yaml"
    values.write_text("\n".join(text) + "\n")
    res = _run(tmp_path, values, "--print")
    assert res.returncode == 1 and "nfs.server" in res.stderr, res.stdout


def test_apply_names_the_context_then_dry_runs_then_applies_the_print_manifest(tmp_path):
    manifest = _run(tmp_path, TEST_VALUES, "--print").stdout
    res = _run(tmp_path, TEST_VALUES, **_stub(tmp_path))
    assert res.returncode == 0, res.stderr
    calls = _calls(tmp_path)
    assert calls[:3] == ["config current-context", "apply --dry-run=server -f -", "apply -f -"]
    assert "kubectl context: stub-context" in res.stdout + res.stderr
    assert (
        (tmp_path / "log" / "1.stdin").read_text() == manifest == (tmp_path / "log" / "2.stdin").read_text()
    )


def test_a_failed_dry_run_applies_nothing(tmp_path):
    res = _run(tmp_path, TEST_VALUES, KUBECTL_STUB_FAIL="dry-run", **_stub(tmp_path))
    assert res.returncode == 1 and "nothing applied" in res.stderr
    assert not any(c.startswith("apply -f") for c in _calls(tmp_path))


def test_diff_only_diffs(tmp_path):
    res = _run(tmp_path, TEST_VALUES, "--diff", **_stub(tmp_path))
    assert res.returncode == 0 and "no differences" in res.stdout
    assert [c for c in _calls(tmp_path) if not c.startswith("config ")] == ["diff -f -"]
    res = _run(tmp_path, TEST_VALUES, "--diff", KUBECTL_STUB_DIFF="2", **_stub(tmp_path))
    assert res.returncode == 1


def test_a_missing_key_in_apply_mode_stops_before_any_kubectl_call(tmp_path):
    res = _run(tmp_path, _values_without(tmp_path, "nfs.server"), **_stub(tmp_path))
    assert res.returncode == 1 and _calls(tmp_path) == []
