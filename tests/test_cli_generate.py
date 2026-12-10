"""T32: CLI generate + regeneration + hand-edit detection (plan 1.8 c2-p2, D2, e3).

    generate ssh-config|ssh-sudo|lock-registry|llm-registry|server-groups|all
             (--out-dir D | --live [--adopt] [--overwrite-hand-edits])

state_dir/generated.json records the sha256 of the last content written or adopted per artifact; a "live"
file whose sha differs is a hand edit (refused, exit 1; others continue) - except the lock registry (never
refused, merge rule 3) and Server-Groups (block markers). regen.after_write = generate all --live when
allow_live_write, else a notice. Every "live" path is a tmp copy (never a real live file).
"""

import hashlib
import io
import json
import shutil
from pathlib import Path

import factories as f
import pytest
from cli_fixtures import RW, _Api, dead_url

from msm_inventory import cli, regen

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
AT = DATASET["import_at"]
OUT_FILES = {
    "ssh_config": "ssh_config",
    "ssh-sudo": "ssh-sudo",
    "registry.yaml": "registry.yaml",
    "servers.yaml": "servers.yaml",
}


@pytest.fixture
def empty_api(fresh_db):
    with f.migrated(fresh_db) as admin, _Api(fresh_db) as server:
        yield server.url, admin


def _live(tmp: Path) -> dict:
    """Tmp copies of the T58B source files as the configured "live" paths."""
    live = tmp / "live"
    (live / "lock").mkdir(parents=True)
    for name in ("ssh_config", "ssh-sudo", "servers.yaml", "Server-Groups.md"):
        shutil.copy(FIX / name, live / name)
    for name in ("registry.yaml", "audit.log"):
        shutil.copy(FIX / name, live / "lock" / name)
    return {
        "ssh_config": str(live / "ssh_config"),
        "ssh_sudo": str(live / "ssh-sudo"),
        "lock_dir": str(live / "lock"),
        "llm_registry": str(live / "servers.yaml"),
        "server_groups": str(live / "Server-Groups.md"),
    }


def run(tmp: Path, url: str, args: list[str], *, paths: dict | None = None, live: bool = False):
    cfg = tmp / "config.json"
    body = {"state_dir": str(tmp / "state"), "paths": paths or {}, "allow_live_write": live}
    cfg.write_text(json.dumps(body), encoding="utf-8")
    env = {"MSM_CONFIG": str(cfg), "SERVER_MANAGEMENT_API_URL": url, "SERVER_MANAGEMENT_API_TOKEN": RW}
    out, err = io.StringIO(), io.StringIO()
    code = cli.main(args, environ=env, out=out, err=err)
    return code, out.getvalue(), err.getvalue()


def _import(tmp: Path, url: str, paths: dict) -> None:
    files = [f"{k}={v}" for k, v in paths.items()]
    code, _out, err = run(tmp, url, ["import", "--initial", "--import-at", AT, "--from-files", *files])
    assert code == 0, err


def _sha(path) -> str:
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _generated(tmp: Path) -> dict:
    return json.loads((tmp / "state" / "generated.json").read_text(encoding="utf-8"))


# ---------------------------------------------------------------- --out-dir


def test_import_export_generate_all_out_dir_equals_the_fixtures(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    out = tmp_path / "out"
    out.mkdir()
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--out-dir", str(out)], paths=paths)
    assert code == 0, err
    for name, fixture in OUT_FILES.items():
        assert (out / name).read_bytes() == (FIX / fixture).read_bytes(), name
    assert (out / "Server-Groups.md").read_bytes() == (FIX / "Server-Groups.generated.md").read_bytes()
    assert stdout.count("written") == 5
    before = {p.name: p.stat().st_mtime_ns for p in out.iterdir()}
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--out-dir", str(out)], paths=paths)
    assert code == 0, err
    assert stdout.count("unchanged") == 5 and "written" not in stdout
    assert {p.name: p.stat().st_mtime_ns for p in out.iterdir()} == before
    # the configured "live" files were only read
    for key, fixture in (("ssh_sudo", "ssh-sudo"), ("server_groups", "Server-Groups.md")):
        assert Path(paths[key]).read_bytes() == (FIX / fixture).read_bytes()


def test_one_artifact_out_dir_and_the_out_dir_must_exist(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    out = tmp_path / "out"
    out.mkdir()
    code, _stdout, err = run(tmp_path, url, ["generate", "llm-registry", "--out-dir", str(out)])
    assert code == 0, err
    assert [p.name for p in out.iterdir()] == ["servers.yaml"]
    code, _stdout, _err = run(tmp_path, url, ["generate", "all", "--out-dir", str(tmp_path / "missing")])
    assert code == 2


def test_out_dir_without_a_template_refuses_only_that_artifact(empty_api, tmp_path):
    url, _ = empty_api
    _import(tmp_path, url, _live(tmp_path))
    out = tmp_path / "out"
    out.mkdir()
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--out-dir", str(out)])  # no paths configured
    assert code == 1
    names = sorted(p.name for p in out.iterdir() if p.name != ".lock")  # .lock: the registry flock
    assert names == ["registry.yaml", "servers.yaml", "ssh_config"]
    assert "ssh-sudo" in err and "server-groups" in err


# ---------------------------------------------------------------- usage / refusal


def test_neither_or_both_modes_are_usage_errors(tmp_path):
    url = dead_url()
    assert run(tmp_path, url, ["generate", "all"])[0] == 2
    out = tmp_path / "out"
    out.mkdir()
    assert run(tmp_path, url, ["generate", "all", "--live", "--out-dir", str(out)])[0] == 2
    assert run(tmp_path, url, ["generate", "planets", "--live"])[0] == 2
    assert run(tmp_path, url, ["generate", "all", "--out-dir", str(out), "--adopt"])[0] == 2


def test_live_without_allow_live_write_or_a_path_is_exit_3(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    before = {k: _sha(v) for k, v in paths.items() if k != "lock_dir"}
    code, _out, err = run(tmp_path, url, ["generate", "all", "--live"], paths=paths, live=False)
    assert code == 3 and "allow_live_write" in err
    partial = {k: v for k, v in paths.items() if k != "llm_registry"}
    code, _out, err = run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=partial, live=True)
    assert code == 3 and "llm_registry" in err
    assert {k: _sha(v) for k, v in paths.items() if k != "lock_dir"} == before
    assert not (tmp_path / "state" / "generated.json").exists()


def test_live_offline_is_exit_4(tmp_path):
    paths = _live(tmp_path)
    code, _out, _err = run(tmp_path, dead_url(), ["generate", "all", "--live"], paths=paths, live=True)
    assert code == 4


# ---------------------------------------------------------------- --live, generated.json, hand edits


def test_adopt_records_hashes_and_generate_live_keeps_the_fixture_bytes(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--live"], paths=paths, live=True)
    assert code == 1  # nothing adopted yet: every hash-checked artifact is refused
    assert "hand-edit detected: ssh_config" in err and "--adopt" in err
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=paths, live=True)
    assert code == 0, err
    gen = _generated(tmp_path)
    assert set(gen) == {"ssh_config", "ssh_sudo", "lock_registry", "llm_registry", "server_groups"}
    for key, fixture in (
        ("ssh_config", "ssh_config"),
        ("ssh_sudo", "ssh-sudo"),
        ("llm_registry", "servers.yaml"),
    ):
        assert Path(paths[key]).read_bytes() == (FIX / fixture).read_bytes()
        assert gen[key] == _sha(paths[key])
    assert Path(paths["server_groups"]).read_bytes() == (FIX / "Server-Groups.generated.md").read_bytes()
    assert gen["server_groups"] == _sha(paths["server_groups"])
    assert gen["lock_registry"] == _sha(Path(paths["lock_dir"]) / "registry.yaml")
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--live"], paths=paths, live=True)
    assert code == 0, err
    assert stdout.count("unchanged") == 5


def test_a_hand_edit_refuses_that_artifact_only(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=paths, live=True)[0] == 0
    ssh = Path(paths["ssh_config"])
    edited = ssh.read_text(encoding="utf-8") + "# hand edit\n"
    ssh.write_text(edited, encoding="utf-8")
    registry = Path(paths["lock_dir"]) / "registry.yaml"
    registry.write_text(
        registry.read_text(encoding="utf-8").replace('"UNLOCKED"', '"LOCKED"'), encoding="utf-8"
    )
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--live"], paths=paths, live=True)
    assert code == 1
    assert "hand-edit detected: ssh_config" in err
    assert ssh.read_text(encoding="utf-8") == edited  # refused: untouched
    assert "lock_registry: written" in stdout  # registry never refused; the local LOCKED wins (rule 3)
    assert '"UNLOCKED"' not in registry.read_text(encoding="utf-8")
    assert stdout.count("unchanged") == 3
    code, stdout, err = run(
        tmp_path, url, ["generate", "ssh-config", "--live", "--overwrite-hand-edits"], paths=paths, live=True
    )
    assert code == 0, err
    assert ssh.read_bytes() == (FIX / "ssh_config").read_bytes()
    assert _generated(tmp_path)["ssh_config"] == _sha(ssh)


def test_an_edited_vault_block_is_refused(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=paths, live=True)[0] == 0
    md = Path(paths["server_groups"])
    edited = md.read_text(encoding="utf-8").replace("| control node, active |", "| control node, edited |")
    assert edited != md.read_text(encoding="utf-8")
    md.write_text(edited, encoding="utf-8")
    code, _stdout, err = run(tmp_path, url, ["generate", "server-groups", "--live"], paths=paths, live=True)
    assert code == 1 and "hand-edit detected: server_groups" in err
    assert md.read_text(encoding="utf-8") == edited
    code, _stdout, err = run(
        tmp_path,
        url,
        ["generate", "server-groups", "--live", "--overwrite-hand-edits"],
        paths=paths,
        live=True,
    )
    assert code == 0, err
    assert md.read_bytes() == (FIX / "Server-Groups.generated.md").read_bytes()


# ---------------------------------------------------------------- regen.after_write wired into writes


NEW_HOST = {
    "group": "compute",
    "aliases": ["omega-box"],
    "interfaces": [{"ip": "192.0.2.77", "is_primary": True}],
    "access": [
        {"protocol": "ssh", "port": 22, "sudo_secret_ref": "MR_EPSILON_BOX_PW", "password_login": False}
    ],
    "ssh_options": [["HostName", "192.0.2.77"], ["User", "svcuser"]],
}


def test_writes_with_allow_live_write_regenerate_all_five(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=paths, live=True)[0] == 0
    doc = tmp_path / "host.json"
    doc.write_text(json.dumps(NEW_HOST), encoding="utf-8")
    code, stdout, err = run(
        tmp_path, url, ["create", "mr-epsilon-box", "--file", str(doc)], paths=paths, live=True
    )
    assert code == 0, err
    for key in ("ssh_config", "ssh_sudo", "server_groups"):
        assert "mr-epsilon-box" in Path(paths[key]).read_text(encoding="utf-8"), key
    registry = (Path(paths["lock_dir"]) / "registry.yaml").read_text(encoding="utf-8")
    assert 'name: "mr-epsilon-box"' in registry
    gen = _generated(tmp_path)
    assert gen["ssh_config"] == _sha(paths["ssh_config"]) and gen["server_groups"] == _sha(
        paths["server_groups"]
    )
    code, stdout, err = run(
        tmp_path,
        url,
        ["set", "mr-epsilon-box", "role=spare", "--source", "owner:t32"],
        paths=paths,
        live=True,
    )
    assert code == 0, err
    for name in ("ssh_config", "ssh_sudo", "lock_registry", "llm_registry", "server_groups"):
        assert f"{name}: unchanged" in err, name


def test_after_write_without_allow_live_write_only_reports(tmp_path):
    from msm_inventory import config

    ctx = cli.Context(config.load({}), {}, io.StringIO(), io.StringIO())
    assert regen.after_write(ctx) == 0
    assert "not regenerated (allow_live_write=false)" in ctx.err.getvalue()


def test_a_refused_regeneration_fails_the_write_command(empty_api, tmp_path):
    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    assert run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=paths, live=True)[0] == 0
    Path(paths["llm_registry"]).write_text("# hand edit\nservers: {}\n", encoding="utf-8")
    code, stdout, err = run(
        tmp_path, url, ["set", "mr-beta-server", "role=gpu", "--source", "owner:t32"], paths=paths, live=True
    )
    assert code == 1
    assert "updated mr-beta-server" in stdout and "hand-edit detected: llm_registry" in err


# ---------------------------------------------------------------- G14 / P2-D5 review follow-ups


def _without_notes(text: str) -> str:
    """The vault file as a pre-P2-D5 import saw it: IP and User cells hold the value only."""
    out = []
    for line in text.split("\n"):
        if line.startswith("| mr-"):
            cells = line.split(" | ")
            cells[1], cells[2] = cells[1].partition(" ")[0], cells[2].partition(" ")[0]
            line = " | ".join(cells)
        out.append(line)
    return "\n".join(out)


def _lossy_import(tmp: Path, url: str, paths: dict) -> None:
    """B12-F4 / G14: a database imported without the vault notes, the live file still has them."""
    stripped = tmp / "lossy-Server-Groups.md"
    stripped.write_text(_without_notes((FIX / "Server-Groups.md").read_text(encoding="utf-8")), "utf-8")
    assert stripped.read_text(encoding="utf-8") != (FIX / "Server-Groups.md").read_text(encoding="utf-8")
    _import(tmp, url, {**paths, "server_groups": str(stripped)})


def test_b12_f4_a_lossy_database_refuses_the_live_adopt_and_names_the_remedy_first(empty_api, tmp_path):
    """P2-D5 review R3 (CLI level) + R2 (the hint): `generate all --live --adopt` against a legacy file whose
    notes the database lacks exits 1, names server_groups and the group only, leaves the file byte-identical,
    and its hint names the re-import before the lossy --overwrite-hand-edits."""
    url, _ = empty_api
    paths = _live(tmp_path)
    _lossy_import(tmp_path, url, paths)
    md = Path(paths["server_groups"])
    before = md.read_bytes()
    code, stdout, err = run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=paths, live=True)
    assert code == 1
    line = next(x for x in err.splitlines() if "server_groups" in x)
    assert line.startswith("inventory: refused: server_groups - legacy table of group compute differs")
    assert "inventory import --initial --replace" in line and "runbook G12" in line
    assert line.index("--replace") < line.index("--overwrite-hand-edits")
    assert "--overwrite-hand-edits drops the vault text the database lacks (lossy)" in line
    assert "192.0.2" not in err and "administrators" not in err and "delta-box" not in err
    assert "server_groups: " not in stdout
    assert md.read_bytes() == before
    out = tmp_path / "out"
    out.mkdir()
    code, stdout, err = run(tmp_path, url, ["generate", "server-groups", "--out-dir", str(out)], paths=paths)
    assert code == 1
    assert "refused: server_groups (server-groups) - legacy table of group compute differs" in err
    assert "192.0.2" not in err and not (out / "Server-Groups.md").exists()
    assert md.read_bytes() == before


def test_a_live_write_keeps_its_backups_in_0700_dirs(empty_api, tmp_path):
    """G14 follow-up: state_dir/backups was 0755 after the switch (makedirs intermediate dir)."""
    import os
    import stat

    url, _ = empty_api
    paths = _live(tmp_path)
    _import(tmp_path, url, paths)
    old = os.umask(0o022)
    try:
        code, _out, err = run(tmp_path, url, ["generate", "all", "--live", "--adopt"], paths=paths, live=True)
    finally:
        os.umask(old)
    assert code == 0, err
    backups = tmp_path / "state" / "backups"
    assert (backups / "server_groups").is_dir()  # the legacy file was converted: its old bytes backed up
    for d in (backups, *backups.iterdir()):
        assert stat.S_IMODE(d.stat().st_mode) == 0o700, d.name
