"""T35: hermes/server-registry wrapper (API backend) + synthetic stub core (plan 1.16, A1, c2-a1, c2-e3).

Sibling `server-registry.msm.json` absent -> the core runs unchanged on $SERVER_REGISTRY (file backend).
Present -> GET /v1/llm-registry -> private tmp YAML (state_dir/tmp, 0600, removed after) -> the core with
SERVER_REGISTRY=<tmp> -> for a write command with exit 0: changed record -> PUT If-Match (+
--authorization), new -> POST /v1/llm, removed -> exit 3; 409 -> exit 3 (concurrent edit); then
regeneration. Offline: reads on a tmp copy of the generated file (STALE), writes exit 4 before the core
runs. Every path is a tmp copy; every spawn goes through run_tool.
"""

import io
import json
import shutil
import sys
from pathlib import Path

import pytest
from cli_fixtures import RW, dead_url, running_api
from subproc import REPO, run_tool
from test_locksync import _reconcile, _setup

from msm_inventory import cli
from msm_inventory import client as api_client
from msm_inventory.generators.llm_registry import render_llm_registry

WRAPPER = REPO / "hermes" / "server-registry"
STUB = REPO / "tests" / "fixtures" / "stubs" / "server-registry-core.py"
FIX = REPO / "tests" / "fixtures" / "synthetic"
BETA = "mr-beta-server"


@pytest.fixture
def api(fresh_db):
    with running_api(fresh_db) as running:
        yield running


def _config(tmp: Path, paths: dict) -> Path:
    cfg = tmp / "config.json"
    body = {"state_dir": str(tmp / "state"), "paths": paths, "allow_live_write": True}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    return cfg


def _install(tmp: Path, url: str | None, sibling: bool = True, core: Path = STUB) -> dict:
    paths = _setup(tmp)
    if url is not None:
        cfg = _config(tmp, paths)
        env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
        out, err = io.StringIO(), io.StringIO()
        assert cli.main(["generate", "all", "--live", "--adopt"], environ=env, out=out, err=err) == 0, (
            err.getvalue()
        )
        _reconcile(tmp, url, paths)  # rewrites config.json (allow_live_write false): write it again
        cfg = _config(tmp, paths)
    else:
        cfg = _config(tmp, paths)
    bin_dir = tmp / "bin"
    bin_dir.mkdir()
    shutil.copy(WRAPPER, bin_dir / "server-registry")
    (bin_dir / "server-registry").chmod(0o700)
    shutil.copy(core, bin_dir / "server-registry-core.py")
    if sibling:
        sib = {"msm_config": str(cfg), "lib_dir": str(REPO / "src")}
        (bin_dir / "server-registry.msm.json").write_text(json.dumps(sib), encoding="utf-8")
    return paths


def _wrapper(tmp: Path, url: str, args: list[str]):
    env = {
        "SERVER_REGISTRY": str(tmp / "unused-by-api-backend.yaml"),
        "SERVER_MANAGEMENT_API_URL": url,
        "SERVER_MANAGEMENT_API_TOKEN": RW,
    }
    return run_tool(
        "server-registry", [sys.executable, str(tmp / "bin" / "server-registry"), *args], env, tmp
    )


def _record(url: str, name: str) -> dict:
    import urllib.request

    req = urllib.request.Request(f"{url}/v1/llm/{name}", headers={"Authorization": f"Bearer {RW}"})
    with urllib.request.urlopen(req, timeout=10) as resp:  # noqa: S310 - local test API
        return json.loads(resp.read())


def _export(url: str) -> dict:
    return api_client.Client(url, RW).get("/export")


def _regenerated(url: str, paths: dict) -> None:
    assert Path(paths["llm_registry"]).read_text(encoding="utf-8") == render_llm_registry(_export(url))


# ---------------------------------------------------------------- API backend


def test_init_of_a_new_record_for_an_alias_posts_it(api, tmp_path):
    url, admin = api
    admin.execute("DELETE FROM llm_server WHERE record_name = 'delta-server'")
    paths = _install(tmp_path, url)
    args = ["init", "delta-server", "--host", "192.0.2.21", "--ssh-user", "ops", "--auth-method", "publickey"]
    res = _wrapper(tmp_path, url, args)
    assert res.returncode == 0, res.stderr
    row = admin.execute(
        "SELECT h.name FROM llm_server l JOIN host h ON h.id = l.host_id WHERE l.record_name = 'delta-server'"
    ).fetchone()
    assert row == ("mr-delta-server",)
    _regenerated(url, paths)
    assert not list((tmp_path / "state" / "tmp").iterdir())  # the private tmp copy is removed


def test_set_append_lock_unlock_round_trip_through_the_api(api, tmp_path):
    url, admin = api
    paths = _install(tmp_path, url)
    steps = [  # B14:g2: argv and record layout of the owner's server-registry
        (
            ["set", BETA, "optimization.objective", "omega objective"],
            lambda r: r["optimization"]["objective"] == "omega objective",
        ),
        (
            ["append", BETA, "history.lessons_learned", "omega"],
            lambda r: r["history"]["lessons_learned"][-1] == "omega",
        ),
        (
            ["unlock", BETA, "--authorization", "owner says ok"],
            lambda r: r["state"]["workload_lock"] is False,
        ),
        (
            ["lock", BETA, "--owner", "hermes", "--reason", "omega-job"],
            lambda r: r["state"]["lock_reason"] == "omega-job",
        ),
        (
            ["authorize-workload", BETA, "--workload", "omega", "--authorization", "owner ok omega"],
            lambda r: r["state"]["authorized_workload"] == "omega",
        ),
        (
            ["verify", BETA, "--alias", "example-alias", "--result", "ok"],
            lambda r: r["verification"]["last_verification_result"] == "ok",
        ),
    ]
    for args, check in steps:
        res = _wrapper(tmp_path, url, args)
        assert res.returncode == 0, (args, res.stderr)
        assert check(_record(url, BETA)), args
        _regenerated(url, paths)
    auth = admin.execute(
        "SELECT detail->>'field', detail->>'authorization' FROM event"
        " WHERE kind = 'llm-authorization' ORDER BY id"
    ).fetchall()
    assert auth == [  # --authorization went to the PUT
        ("state.workload_lock", "owner says ok"),
        ("state.authorized_workload", "owner ok omega"),
    ]
    assert "last_verified_at: 2026-02-01\n" in Path(paths["llm_registry"]).read_text(encoding="utf-8")


def test_b16_g5_lock_with_workload_through_the_wrapper(api, tmp_path):
    """B16:g5: the live `lock NAME --owner O --reason R --workload W` sets the workload lock and workload."""
    url, _admin = api
    paths = _install(tmp_path, url)
    res = _wrapper(tmp_path, url, ["unlock", BETA, "--authorization", "owner says ok"])
    assert res.returncode == 0, res.stderr
    res = _wrapper(
        tmp_path, url, ["lock", BETA, "--owner", "hermes", "--reason", "omega-job", "--workload", "omega"]
    )
    assert res.returncode == 0, res.stderr
    state = _record(url, BETA)["state"]
    assert state["workload_lock"] is True and state["authorized_workload"] == "omega"
    _regenerated(url, paths)


def test_a_date_stays_a_date_in_the_core_tmp_file(api, tmp_path):
    url, _admin = api
    _install(tmp_path, url)
    res = _wrapper(tmp_path, url, ["show", BETA])
    assert res.returncode == 0, res.stderr
    assert json.loads(res.stdout)["verification"]["last_verified_at"] == "<date 2026-01-15>"


RACE_CORE = """
import json, os, runpy, sys, urllib.request
url, token = os.environ["SERVER_MANAGEMENT_API_URL"], os.environ["SERVER_MANAGEMENT_API_TOKEN"]
def call(method, body=None, etag=None):
    req = urllib.request.Request(url + "/v1/llm/mr-beta-server", method=method,
                                 data=None if body is None else json.dumps(body).encode())
    req.add_header("Authorization", "Bearer " + token)
    req.add_header("Content-Type", "application/json")
    if etag:
        req.add_header("If-Match", etag)
    with urllib.request.urlopen(req, timeout=10) as resp:
        return json.loads(resp.read()), resp.headers.get("ETag")
record, etag = call("GET")
record["optimization"]["objective"] = "changed by another writer"
call("PUT", {"record": record}, etag)
sys.argv[0] = "core"
runpy.run_path(os.path.join(os.path.dirname(os.path.abspath(__file__)), "stub-core.py"), run_name="__main__")
"""


def test_a_concurrent_edit_is_exit_3(api, tmp_path):
    url, _admin = api
    race = tmp_path / "race-core.py"
    race.write_text(RACE_CORE, encoding="utf-8")
    _install(tmp_path, url, core=race)
    shutil.copy(STUB, tmp_path / "bin" / "stub-core.py")
    res = _wrapper(tmp_path, url, ["set", BETA, "optimization.objective", "mine"])
    assert res.returncode == 3, res.stderr
    assert "concurrent edit" in res.stderr
    assert _record(url, BETA)["optimization"]["objective"] == "changed by another writer"


def test_offline_writes_exit_4_before_the_core_and_reads_are_stale(api, tmp_path):
    url, _admin = api
    _install(tmp_path, url)
    res = _wrapper(tmp_path, dead_url(), ["set", BETA, "optimization.objective", "x"])
    assert res.returncode == 4, res.stderr
    assert "argv=" not in res.stderr  # the core never ran
    res = _wrapper(tmp_path, dead_url(), ["list"])
    assert res.returncode == 0, res.stderr
    assert "STALE" in res.stderr and BETA in res.stdout.split()


# ---------------------------------------------------------------- file backend, preconditions


def test_without_the_sibling_config_the_core_runs_unchanged(tmp_path):
    _install(tmp_path, None, sibling=False)
    reg = tmp_path / "servers.yaml"
    shutil.copy(FIX / "servers.yaml", reg)
    env = {"SERVER_REGISTRY": str(reg)}
    wrapped = run_tool(
        "server-registry", [sys.executable, str(tmp_path / "bin" / "server-registry"), "list"], env, tmp_path
    )
    direct = run_tool(
        "server-registry",
        [sys.executable, str(tmp_path / "bin" / "server-registry-core.py"), "list"],
        env,
        tmp_path,
    )
    assert (wrapped.returncode, wrapped.stdout, wrapped.stderr) == (
        direct.returncode,
        direct.stdout,
        direct.stderr,
    )
    assert wrapped.returncode == 0 and BETA in wrapped.stdout


def test_forbid_live_without_server_registry_is_exit_2(tmp_path):
    _install(tmp_path, None)
    res = run_tool("stub", [str(tmp_path / "bin" / "server-registry"), "list"], {}, tmp_path)
    assert res.returncode == 2, res.stderr
    assert "argv=" not in res.stderr


def test_the_client_sends_if_match(monkeypatch):
    seen = {}

    class _Resp:
        def __enter__(self):
            return self

        def __exit__(self, *exc):
            return False

        def read(self, n=-1):
            return b"{}"

    c = api_client.Client("http://127.0.0.1:9", "t" * 40)

    def opener(req, timeout):
        seen["if-match"] = req.get_header("If-match")
        return _Resp()

    monkeypatch.setattr(c, "_open", opener)
    c.request("PUT", "/llm/x", {"record": {}}, headers={"If-Match": '"7"'})
    assert seen["if-match"] == '"7"'


def test_the_wrapper_has_no_live_default():
    text = WRAPPER.read_text(encoding="utf-8")
    assert "/opt/data" not in text and "/opt/hermes" not in text and "DEFAULT" not in text


# ---------------------------------------------------------------- B14 rework (g1, g3/B14-D1, g4)


@pytest.mark.parametrize(
    "mark",
    [["--mark", "benchmark_completed"], ["--mark=benchmark_completed"], ["--ma", "benchmark_completed"]],
    ids=["mark", "mark=", "abbrev"],
)
def test_b14_g1_a_checklist_mark_is_pushed_although_the_core_exits_1(api, tmp_path, mark):
    url, _admin = api
    paths = _install(tmp_path, url)
    assert _record(url, BETA)["checklist"]["benchmark_completed"] is False
    res = _wrapper(tmp_path, url, ["checklist", BETA, *mark])
    assert res.returncode == 1, res.stderr  # items are still open: the core's own exit code
    assert _record(url, BETA)["checklist"]["benchmark_completed"] is True
    _regenerated(url, paths)


@pytest.mark.parametrize(
    "auth", [["--authorization=owner says ok"], ["--auth", "owner says ok"]], ids=["equals", "abbrev"]
)
def test_b14_g1_the_authorization_is_found_in_every_form_the_core_accepts(api, tmp_path, auth):
    url, admin = api
    _install(tmp_path, url)
    res = _wrapper(tmp_path, url, ["unlock", BETA, *auth])
    assert res.returncode == 0, res.stderr
    assert _record(url, BETA)["state"]["workload_lock"] is False
    row = admin.execute(
        "SELECT detail->>'authorization' FROM event WHERE kind = 'llm-authorization' ORDER BY id DESC LIMIT 1"
    ).fetchone()
    assert row == ("owner says ok",)


def test_b14_g1_an_abbreviated_mark_offline_is_a_write_and_refused(api, tmp_path):
    url, _admin = api
    _install(tmp_path, url)
    res = _wrapper(tmp_path, dead_url(), ["checklist", BETA, "--ma", "benchmark_completed"])
    assert res.returncode == 4 and "argv=" not in res.stderr


@pytest.fixture(scope="module")
def no_yaml_python(tmp_path_factory) -> str:
    """An interpreter WITHOUT PyYAML (a bare venv of this interpreter's base) - like /usr/bin/python3 on the
    Hermes host (B14:g3)."""
    tmp = tmp_path_factory.mktemp("noyaml")
    venv = tmp / "venv"
    res = run_tool("python", [sys.executable, "-m", "venv", "--without-pip", str(venv)], {}, tmp)
    assert res.returncode == 0, res.stderr
    return str(venv / "bin" / "python")


def _wrapper_with(tmp: Path, python: str, url: str, args: list[str]):
    env = {
        "SERVER_REGISTRY": str(tmp / "unused-by-api-backend.yaml"),
        "SERVER_MANAGEMENT_API_URL": url,
        "SERVER_MANAGEMENT_API_TOKEN": RW,
    }
    return run_tool("server-registry", [python, str(tmp / "bin" / "server-registry"), *args], env, tmp)


def _sibling_python(tmp: Path, python: str | None) -> None:
    path = tmp / "bin" / "server-registry.msm.json"
    sib = json.loads(path.read_text(encoding="utf-8"))
    if python is None:
        sib.pop("python", None)
    else:
        sib["python"] = python
    path.write_text(json.dumps(sib), encoding="utf-8")


def test_b14_g3_without_pyyaml_the_wrapper_reexecs_under_the_sibling_python(api, tmp_path, no_yaml_python):
    url, _admin = api
    _install(tmp_path, url)
    _sibling_python(tmp_path, sys.executable)
    res = _wrapper_with(tmp_path, no_yaml_python, url, ["list"])
    assert res.returncode == 0, res.stderr
    assert BETA in res.stdout.split()
    res = _wrapper_with(tmp_path, no_yaml_python, url, ["set", BETA, "optimization.objective", "omega"])
    assert res.returncode == 0, res.stderr
    assert _record(url, BETA)["optimization"]["objective"] == "omega"


def test_b14_g3_without_pyyaml_and_without_a_sibling_python_one_line_no_traceback(
    api, tmp_path, no_yaml_python
):
    url, _admin = api
    _install(tmp_path, url)
    _sibling_python(tmp_path, None)
    res = _wrapper_with(tmp_path, no_yaml_python, url, ["list"])
    assert res.returncode == 1 and "Traceback" not in res.stderr and "PyYAML" in res.stderr
    res = _wrapper_with(tmp_path, no_yaml_python, url, ["set", BETA, "optimization.objective", "omega"])
    assert res.returncode == 4 and "Traceback" not in res.stderr


def test_b14_g4_an_api_error_of_the_first_get_is_one_line(api, tmp_path):
    url, _admin = api
    _install(tmp_path, url)
    env = {"SERVER_REGISTRY": str(tmp_path / "x.yaml"), "SERVER_MANAGEMENT_API_URL": url}
    env["SERVER_MANAGEMENT_API_TOKEN"] = "t" * 40  # unknown token -> 401
    res = run_tool(
        "server-registry", [sys.executable, str(tmp_path / "bin" / "server-registry"), "list"], env, tmp_path
    )
    assert res.returncode == 1 and "Traceback" not in res.stderr
