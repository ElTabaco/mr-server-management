"""T34 / c3-e1: the SSH guard fails CLOSED with the wrapper, even with the dev env.

`ssh -G` runs through run_tool kind ssh, so ssh and every `Match exec` child carry the dev env
(MSM_FORBID_LIVE=1 plus the guard PYTHONPATH - exactly what an exported env would give). The config is the
REAL SSH_GUARD_BLOCK (plan 0 fact 3, asserted verbatim) with the guard path replaced ONCE by a tmp copy of
hermes/server-lock (sibling core = the synthetic stub), followed by the Host entries of the dataset. LOCKED
-> `proxycommand /bin/false`; an UNLOCKED host in the tmp registry -> none for its names only (non-vacuous
control). ssh missing is a FAILURE, not a skip.
"""

import json
import shutil
from pathlib import Path

import pytest
from subproc import REPO, run_tool

from msm_inventory.generators.ssh_config import render_ssh_config
from msm_inventory.generators.ssh_guard import GUARD_PATH, SSH_GUARD_BLOCK

FIX = REPO / "tests" / "fixtures" / "synthetic"
EXPECTED = json.loads((FIX / "expected_snapshot.json").read_text(encoding="utf-8"))
PLAN_FACT_3 = 'Match exec "/opt/data/bin/server-lock check %n -q >/dev/null 2>&1; [ \\"$?\\" = 3 ]"'
BLOCKED = "proxycommand /bin/false"


def _aliases() -> dict[str, list[str]]:
    """host name -> its ssh_config Host names that are not IP addresses."""
    out = {}
    for h in EXPECTED["hosts"]:
        names = (h["artifacts"].get("ssh_config") or {}).get("names") or []
        names = [n for n in names if not n.replace(".", "").isdigit()]
        if names:
            out[h["name"]] = names
    return out


def _registry(unlocked: str | None) -> str:
    lines = ["# synthetic registry (T34)", "version: 1", 'default_state: "LOCKED"', "", "hosts:"]
    for h in EXPECTED["hosts"]:
        lines.append(f"  - name: {json.dumps(h['name'])}")
        lines.append(f"    aliases: {json.dumps(h.get('aliases') or [])}")
        state = "UNLOCKED" if h["name"] == unlocked else "LOCKED"
        lines.append(f"    state: {json.dumps(state)}")
        if state == "UNLOCKED":
            lines.append('    unlocked_for: "omega"')
    return "\n".join(lines) + "\n"


def _setup(tmp: Path, unlocked: str | None = None, core: bool = True) -> Path:
    bin_dir, lock = tmp / "bin", tmp / "lock"
    bin_dir.mkdir()
    lock.mkdir()
    shutil.copy(REPO / "hermes" / "server-lock", bin_dir / "server-lock")
    (bin_dir / "server-lock").chmod(0o700)
    if core:
        shutil.copy(REPO / "tests" / "fixtures" / "stubs" / "server-lock-core", bin_dir / "server-lock-core")
        (bin_dir / "server-lock-core").chmod(0o700)
    (lock / "registry.yaml").write_text(_registry(unlocked), encoding="utf-8")
    text = render_ssh_config(EXPECTED)
    guard = "\n".join(SSH_GUARD_BLOCK[2:])  # B16-D1: the real form carries the two directives only
    assert text.count(guard) == 1 and text.count(GUARD_PATH) == 1
    conf = tmp / "ssh.conf"
    conf.write_text(text.replace(GUARD_PATH, str(bin_dir / "server-lock")), encoding="utf-8")
    conf.chmod(0o600)
    return conf


def _ssh_g(tmp: Path, conf: Path, alias: str, lock_dir: bool = True) -> str:
    if shutil.which("ssh") is None:
        pytest.fail("ssh is missing: the fail-closed guard cannot be proven (c3-e1: FAIL, not skip)")
    env = {"SERVER_LOCK_DIR": str(tmp / "lock")} if lock_dir else {}
    res = run_tool("ssh", ["ssh", "-G", "-F", str(conf), alias], env, tmp)
    assert res.returncode == 0, res.stderr
    return res.stdout.lower()


def test_the_guard_block_is_plan_fact_3_verbatim():
    assert SSH_GUARD_BLOCK[2] == PLAN_FACT_3
    assert SSH_GUARD_BLOCK[3] == "    ProxyCommand /bin/false"


def test_every_locked_alias_is_blocked(tmp_path):
    conf = _setup(tmp_path)
    names = [n for ns in _aliases().values() for n in ns]
    assert len(names) >= 10
    for alias in names:
        assert BLOCKED in _ssh_g(tmp_path, conf, alias), alias


def test_an_unlocked_host_is_not_blocked_and_only_it(tmp_path):
    aliases = _aliases()
    open_host = "mr-gamma-nas"
    conf = _setup(tmp_path, unlocked=open_host)
    for host, names in aliases.items():
        for alias in names:
            out = _ssh_g(tmp_path, conf, alias)
            if host == open_host:
                assert BLOCKED not in out, alias  # the non-vacuous control: the guard really runs
            else:
                assert BLOCKED in out, alias


def test_without_server_lock_dir_every_alias_is_blocked(tmp_path):
    conf = _setup(tmp_path, unlocked="mr-gamma-nas")
    for names in _aliases().values():
        for alias in names:
            assert BLOCKED in _ssh_g(tmp_path, conf, alias, lock_dir=False), alias


def test_without_the_core_every_alias_is_blocked(tmp_path):
    conf = _setup(tmp_path, unlocked="mr-gamma-nas", core=False)
    for names in _aliases().values():
        for alias in names:
            assert BLOCKED in _ssh_g(tmp_path, conf, alias), alias
