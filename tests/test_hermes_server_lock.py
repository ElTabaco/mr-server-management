"""T34: hermes/server-lock wrapper + synthetic stub core (plan 1.16, 1.7 r13, s1, D3, c2-e3, c3-e1).

The wrapper execs its sibling `server-lock-core` for every command except unlock/relock/add, which go to
lockops through the sibling `server-lock.msm.json`. FAIL CLOSED (c3-e1): for check, refuse and a missing
subcommand every outcome other than a successful os.execv exits 3. Every wrapper, core, registry and config
is a tmp copy; every spawn goes through run_tool (guard env built into the child env only).
"""

import importlib.machinery
import importlib.util
import json
import os
import shutil
from pathlib import Path

import pytest
from cli_fixtures import RW, dead_url, running_api
from subproc import REPO, run_tool

WRAPPER = REPO / "hermes" / "server-lock"
STUB = REPO / "tests" / "fixtures" / "stubs" / "server-lock-core"
FIX = REPO / "tests" / "fixtures" / "synthetic"
ALPHA, GAMMA, ETA = "mr-alpha-server", "mr-gamma-nas", "mr-eta-device"


def _install(tmp: Path, core: bool = True, sibling: dict | None = None) -> Path:
    """tmp/bin/server-lock (+ core, + sibling config) and tmp/lock/{registry.yaml,audit.log}."""
    bin_dir = tmp / "bin"
    bin_dir.mkdir(exist_ok=True)
    shutil.copy(WRAPPER, bin_dir / "server-lock")
    (bin_dir / "server-lock").chmod(0o700)
    if core:
        shutil.copy(STUB, bin_dir / "server-lock-core")
        (bin_dir / "server-lock-core").chmod(0o700)
    if sibling is not None:
        (bin_dir / "server-lock.msm.json").write_text(json.dumps(sibling), encoding="utf-8")
    lock = tmp / "lock"
    lock.mkdir(exist_ok=True)
    for name in ("registry.yaml", "audit.log"):
        if not (lock / name).exists():
            shutil.copy(FIX / name, lock / name)
    return bin_dir / "server-lock"


def _wrapper(tmp, args, env=None, kind="server-lock"):
    env = {"SERVER_LOCK_DIR": str(tmp / "lock"), **(env or {})}
    return run_tool(kind, [str(tmp / "bin" / "server-lock"), *args], env, tmp)


def _core(tmp, args, env=None):
    env = {"SERVER_LOCK_DIR": str(tmp / "lock"), **(env or {})}
    return run_tool("core", [str(tmp / "bin" / "server-lock-core"), *args], env, tmp)


def _same(a, b) -> bool:
    return (a.returncode, a.stdout, a.stderr) == (b.returncode, b.stdout, b.stderr)


# ---------------------------------------------------------------- pass-through (exec of the core)


@pytest.mark.parametrize(
    "args",
    [
        ["check", ALPHA],
        ["check", GAMMA, "-q"],
        ["check", "mr-gamma"],
        ["check", "omega-box"],
        ["refuse", GAMMA],
        ["refuse", ALPHA],
        ["status"],
        ["review-endpoint", "http://omega-box.invalid:8080/v1"],
    ],
)
def test_core_commands_are_identical_to_calling_the_core(tmp_path, args):
    _install(tmp_path)
    wrapped, direct = _wrapper(tmp_path, args), _core(tmp_path, args)
    assert _same(wrapped, direct), (wrapped, direct)
    assert f"argv={json.dumps(args)}" in wrapped.stderr


def test_the_stub_core_has_no_default_dir(tmp_path):
    _install(tmp_path)
    res = run_tool("core", [str(tmp_path / "bin" / "server-lock-core"), "status"], {}, tmp_path)
    assert res.returncode == 2 and "SERVER_LOCK_DIR" in res.stderr


# ---------------------------------------------------------------- fail closed (c3-e1)


def _bad_core(tmp: Path, how: str) -> None:
    core = tmp / "bin" / "server-lock-core"
    if how == "missing":
        core.unlink()
    elif how == "mode-0644":
        core.chmod(0o644)
    elif how == "directory":
        core.unlink()
        core.mkdir()
    elif how == "bad-interpreter":
        core.write_text("#!/nonexistent/omega-interpreter\nexit 0\n", encoding="utf-8")
        core.chmod(0o700)
    elif how == "not-a-program":
        core.write_bytes(b"\x7fELF\x00\x00garbage")
        core.chmod(0o700)


BAD = ["missing", "mode-0644", "directory", "bad-interpreter", "not-a-program"]


@pytest.mark.parametrize("how", BAD)
@pytest.mark.parametrize("cmd", ["check", "refuse"])
def test_check_and_refuse_exit_3_for_every_core_failure(tmp_path, how, cmd):
    _install(tmp_path)
    _bad_core(tmp_path, how)
    res = _wrapper(tmp_path, [cmd, ALPHA])  # ALPHA is UNLOCKED: a working core would exit 0
    assert res.returncode == 3, (how, res.stderr)
    assert "argv=" not in res.stderr  # nothing exec'd


@pytest.mark.parametrize("how", ["missing", "directory"])
def test_a_missing_subcommand_with_a_bad_core_is_exit_3(tmp_path, how):
    _install(tmp_path)
    _bad_core(tmp_path, how)
    assert _wrapper(tmp_path, []).returncode == 3


@pytest.mark.parametrize("cmd", ["check", "refuse"])
def test_forbid_live_without_server_lock_dir_is_exit_3_for_check_and_refuse(tmp_path, cmd):
    _install(tmp_path)
    res = run_tool("stub", [str(tmp_path / "bin" / "server-lock"), cmd, ALPHA], {}, tmp_path)
    assert res.returncode == 3, res.stderr
    assert "argv=" not in res.stderr
    assert "unset MSM_FORBID_LIVE" in res.stderr and "PYTHONPATH" in res.stderr  # c4-e7: name the leaked env


@pytest.mark.parametrize("cmd", [["status"], ["review-endpoint", "http://omega-box.invalid/v1"]])
def test_other_commands_keep_their_codes(tmp_path, cmd):
    _install(tmp_path)
    res = run_tool("stub", [str(tmp_path / "bin" / "server-lock"), *cmd], {}, tmp_path)
    assert res.returncode == 2, res.stderr  # precondition
    _bad_core(tmp_path, "missing")
    assert _wrapper(tmp_path, cmd).returncode == 3  # missing core


def _load(tmp: Path):
    path = _install(tmp)
    loader = importlib.machinery.SourceFileLoader("msm_server_lock_wrapper", str(path))
    spec = importlib.util.spec_from_loader("msm_server_lock_wrapper", loader)
    mod = importlib.util.module_from_spec(spec)
    loader.exec_module(mod)
    assert mod.__name__ != "__main__"
    return mod


class _Exit(BaseException):
    def __init__(self, code):
        super().__init__(code)
        self.code = code


@pytest.mark.parametrize(
    "exc", [RuntimeError("boom"), OSError(8, "Exec format error"), SystemExit(2), KeyboardInterrupt()]
)
@pytest.mark.parametrize("cmd", ["check", "refuse"])
def test_an_exception_from_execv_is_exit_3(tmp_path, monkeypatch, exc, cmd):
    mod = _load(tmp_path)
    calls = []

    def execv(path, argv):
        calls.append((path, argv))
        raise exc

    def _exit(code):
        raise _Exit(code)

    monkeypatch.setattr(os, "execv", execv)
    monkeypatch.setattr(os, "_exit", _exit)
    monkeypatch.setenv("SERVER_LOCK_DIR", str(tmp_path / "lock"))
    with pytest.raises(_Exit) as got:
        mod.run(["server-lock", cmd, ALPHA])
    assert got.value.code == 3
    assert calls and calls[0][1][1:] == [cmd, ALPHA]


def test_an_exception_before_execv_is_exit_3(tmp_path, monkeypatch):
    mod = _load(tmp_path)

    def _exit(code):
        raise _Exit(code)

    def broken(*_a, **_k):
        raise MemoryError

    monkeypatch.setattr(os, "_exit", _exit)
    monkeypatch.setattr(mod, "main", broken)
    with pytest.raises(_Exit) as got:
        mod.run(["server-lock", "check", ALPHA])
    assert got.value.code == 3


# ---------------------------------------------------------------- unlock / relock / add -> lockops


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _sibling(tmp: Path) -> dict:
    cfg = tmp / "config.json"
    body = {"state_dir": str(tmp / "state"), "paths": {"lock_dir": str(tmp / "lock")}}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    return {"msm_config": str(cfg), "lib_dir": str(REPO / "src")}


def _api_env(url):
    return {"SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}


def _registry_state(tmp: Path, name: str) -> str:
    from msm_inventory.parsers import lock_registry

    reg = lock_registry.parse((tmp / "lock" / "registry.yaml").read_text(encoding="utf-8"))
    return next(h["state"] for h in reg.hosts if h["name"] == name)


def test_unlock_goes_through_the_api_and_writes_the_registry(api, tmp_path):
    url, admin = api
    _install(tmp_path, sibling=_sibling(tmp_path))
    args = ["unlock", GAMMA, "--task", "omega", "--authorization", "owner ok"]
    res = _wrapper(tmp_path, args, _api_env(url))
    assert res.returncode == 0, res.stderr
    assert "argv=" not in res.stderr  # lockops, not the core
    assert _registry_state(tmp_path, GAMMA) == "UNLOCKED"
    state = admin.execute(
        "SELECT l.state FROM host_lock l JOIN host h ON h.id = l.host_id WHERE h.name = %s", (GAMMA,)
    ).fetchone()
    assert state == ("UNLOCKED",)


def test_unlock_offline_is_exit_4_and_relock_offline_is_queued(tmp_path):
    _install(tmp_path, sibling=_sibling(tmp_path))
    args = ["unlock", GAMMA, "--task", "omega", "--authorization", "owner ok"]
    assert _wrapper(tmp_path, args, _api_env(dead_url())).returncode == 4
    assert _registry_state(tmp_path, GAMMA) == "LOCKED"
    res = _wrapper(tmp_path, ["relock", ALPHA], _api_env(dead_url()))
    assert res.returncode == 0, res.stderr
    assert "QUEUED" in res.stdout + res.stderr
    assert _registry_state(tmp_path, ALPHA) == "LOCKED"
    assert (tmp_path / "state" / "queue" / "relock.jsonl").read_text(encoding="utf-8").strip()


def test_add_posts_the_host_locked(api, tmp_path):
    url, admin = api
    _install(tmp_path, sibling=_sibling(tmp_path))
    args = ["add", "omega-box", "--group", "lab", "--ip", "192.0.2.99", "--alias", "omega"]
    res = _wrapper(tmp_path, args, _api_env(url))
    assert res.returncode == 0, res.stderr
    row = admin.execute(
        "SELECT h.name, coalesce(l.state, 'LOCKED') FROM host h LEFT JOIN host_lock l ON l.host_id = h.id"
        " WHERE h.name = 'omega-box'"
    ).fetchone()
    assert row == ("omega-box", "LOCKED")
    aliases = admin.execute(
        "SELECT alias FROM host_alias a JOIN host h ON h.id = a.host_id WHERE h.name = 'omega-box'"
    )
    assert [r[0] for r in aliases] == ["omega"]
    assert _wrapper(tmp_path, args[:1] + ["zeta-box", "--group", "lab"], _api_env(dead_url())).returncode == 4


@pytest.mark.parametrize(
    "args", [["unlock", GAMMA, "--task", "t", "--authorization", "a"], ["add", "omega-box"]]
)
def test_without_the_sibling_config_unlock_and_add_are_exit_4(tmp_path, args):
    _install(tmp_path)
    before = (tmp_path / "lock" / "registry.yaml").read_bytes()
    res = _wrapper(tmp_path, args)
    assert res.returncode == 4, res.stderr
    assert (tmp_path / "lock" / "registry.yaml").read_bytes() == before


def test_without_the_sibling_config_relock_runs_the_core_relock(tmp_path):
    _install(tmp_path)
    assert _registry_state(tmp_path, ALPHA) == "UNLOCKED"
    res = _wrapper(tmp_path, ["relock", ALPHA])
    assert res.returncode == 0, res.stderr
    assert 'argv=["relock", "mr-alpha-server"]' in res.stderr  # the core ran
    assert _registry_state(tmp_path, ALPHA) == "LOCKED"


def test_a_sibling_config_with_a_missing_lib_falls_back_like_a_missing_config(tmp_path):
    _install(
        tmp_path, sibling={"msm_config": str(tmp_path / "nope.json"), "lib_dir": str(tmp_path / "nolib")}
    )
    args = ["unlock", GAMMA, "--task", "t", "--authorization", "a"]
    assert _wrapper(tmp_path, args).returncode == 4
    res = _wrapper(tmp_path, ["relock", ALPHA])
    assert res.returncode == 0 and "argv=" in res.stderr


def test_the_wrapper_has_no_live_default_and_uses_stdlib_only_at_the_top():
    text = WRAPPER.read_text(encoding="utf-8")
    assert "/opt/data" not in text and "/opt/hermes" not in text
    head = text.split("def ", 1)[0]
    imports = [line for line in head.splitlines() if line.startswith(("import ", "from "))]
    assert imports and all(line in ("import os", "import sys") for line in imports), imports


# ---------------------------------------------------------------- B14 rework (k1, k2, k3, B14-D2)

TOKENS = ["192.0.2.10", "MR-ALPHA-SERVER", "ops@mr-alpha-server", "MR-Alpha"]


@pytest.mark.parametrize("token", TOKENS)
def test_b14_the_stub_core_resolves_hosts_like_the_live_core(tmp_path, token):
    _install(tmp_path)
    res = _core(tmp_path, ["check", token, "-q"])
    assert res.returncode == 0, res.stderr  # ALPHA is UNLOCKED in the fixture
    assert _core(tmp_path, ["check", "omega-box", "-q"]).returncode == 3


def test_b14_k3_the_stub_core_refuse_always_exits_3(tmp_path):
    _install(tmp_path)
    res = _core(tmp_path, ["refuse", ALPHA])  # UNLOCKED, still refused (the live contract)
    assert res.returncode == 3


@pytest.mark.parametrize("token", TOKENS)
def test_b14_k1_relock_through_the_wrapper_offline_closes_the_guard(tmp_path, token):
    _install(tmp_path, sibling=_sibling(tmp_path))
    assert _wrapper(tmp_path, ["check", token, "-q"]).returncode == 0
    res = _wrapper(tmp_path, ["relock", token], _api_env(dead_url()))
    assert res.returncode == 0, res.stderr
    assert _registry_state(tmp_path, ALPHA) == "LOCKED"
    assert _wrapper(tmp_path, ["check", token, "-q"]).returncode == 3


@pytest.mark.parametrize(
    "config_text",
    ["{not json", json.dumps({"state_dir": "STATE"})],  # unparsable config; no paths.lock_dir (exit 2)
    ids=["bad-json", "no-lock-dir"],
)
def test_b14_k2_any_lockops_failure_falls_back_to_the_core_relock(tmp_path, config_text):
    sibling = _sibling(tmp_path)
    Path(sibling["msm_config"]).write_text(
        config_text.replace("STATE", str(tmp_path / "state")), encoding="utf-8"
    )
    _install(tmp_path, sibling=sibling)
    res = _wrapper(tmp_path, ["relock", "192.0.2.10"], _api_env(dead_url()))
    assert res.returncode == 0, res.stderr
    assert 'argv=["relock", "192.0.2.10"]' in res.stderr  # the core ran with the same argv
    assert _registry_state(tmp_path, ALPHA) == "LOCKED"


def test_b14_k1_relock_host_with_all_through_the_core_relocks_every_host(tmp_path):
    _install(tmp_path)
    res = _wrapper(tmp_path, ["relock", "omega-box", "--all"])
    assert res.returncode == 0, res.stderr
    assert _registry_state(tmp_path, ALPHA) == "LOCKED"
