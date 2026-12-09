"""B18-D1: kubernetes/apply.sh reads the deploy-time values file ONLY from VALUES_FILE.

The public repository never names the owner's NFS directory (plan 0 wins over the example of plan 1.12): there
is no default path, an unset VALUES_FILE stops the script before anything is read or applied (exit 1, the
message names VALUES_FILE and the README section). kubectl is never reached: the test puts no kubectl on PATH
and the script stops first.
"""

from __future__ import annotations

import os
import re
import shutil

from subproc import REPO, run_tool

APPLY = REPO / "kubernetes" / "apply.sh"


def _copy(tmp):
    """run_tool runs bash scripts from tmp or scripts/ only: run a copy (it stops before using its dir)."""
    (tmp / "empty-bin").mkdir()
    shutil.copy2(APPLY, tmp / "apply.sh")
    return str(tmp / "apply.sh")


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
