"""Tests for scripts/leak-guard.py (plan 1.11) and scripts/check-no-real-values.sh.

Every "real-looking" value below is synthetic and assembled at run time (string concatenation), so
neither this file nor the repository contains a literal the CI real-value guard would flag.
"""

import importlib.util
import json
import os
import shutil
import stat
from pathlib import Path

import pytest
import subproc

ROOT = Path(__file__).resolve().parent.parent
LEAK_GUARD = ROOT / "scripts" / "leak-guard.py"
CHECK_REAL = ROOT / "scripts" / "check-no-real-values.sh"

# Synthetic "real" values (never real; built so no literal appears in the file).
PLANTED = "zorb" + "lax-host"
PLANTED_ALIAS = "zorb" + "lax"
PLANTED_IP = "10." + "77.66.55"
PLANTED_MAC = ":".join(["02", "1a", "2b", "3c", "4d", "5e"])
PLANTED_USER = "kplum" + "berx"
PLANTED_SECRET = "ZORBLAX_SUDO" + "_PASSWORD"
PLANTED_GROUP = "quux" + "fleet"
PLANTED_MODEL = "frob" + "nik-coder-7b"
PLANTED_TEXT = "nur fuer den quux" + "fleet medien stapel"


def _load_module():
    spec = importlib.util.spec_from_file_location("leak_guard", LEAK_GUARD)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


@pytest.fixture(scope="module")
def lg():
    return _load_module()


def _git_env(home: Path) -> dict:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(home),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "LC_ALL": "C",
    }
    return env


# B1-n1 (T25): every spawn goes through tests/subproc.py run_tool (guard env in the child; git only in
# tmp repos, bash only for tmp or scripts/ scripts, hooks = executables under tmp).
# _TMP is the current test's tmp_path.
_TMP: list[Path] = []


@pytest.fixture(autouse=True)
def _tmp_root(tmp_path):
    _TMP[:] = [tmp_path]
    yield
    _TMP.clear()


def _kind(cmd) -> str:
    exe = os.path.basename(str(cmd[0]))
    return exe if exe in ("git", "bash") else "stub"


def _run(cmd, cwd, env, stdin=None):
    return subproc.run_tool(_kind(cmd), [str(c) for c in cmd], env, _TMP[0], cwd=cwd, input=stdin)


# ---------------------------------------------------------------- build


def _write_sources(src: Path) -> list[str]:
    src.mkdir(parents=True, exist_ok=True)
    (src / "registry.yaml").write_text(
        "# header 1\n# header 2\n# header 3\n# header 4\n"
        'version: 1\ndefault_state: "LOCKED"\n\nhosts:\n'
        f'  - name: "{PLANTED}"\n'
        f'    aliases: ["{PLANTED_ALIAS}"]\n'
        f'    ip: "{PLANTED_IP}"\n'
        f'    group: "{PLANTED_GROUP}"\n'
        '    state: "LOCKED"\n'
        '  - name: "node-a"\n'
        '    group: "development"\n'
        "\n# Standing exceptions\nexceptions:\n"
        '  - id: "example-review"\n'
        f'    preferred_model: "{PLANTED_MODEL}"\n'
        f'    purpose: "{PLANTED_TEXT}"\n',
        encoding="utf-8",
    )
    (src / "audit.log").write_text(
        json.dumps({"action": "unlock", "host": PLANTED, "by": "owner", "authorization": PLANTED_TEXT})
        + "\n",
        encoding="utf-8",
    )
    (src / "config").write_text(
        "# header\n# Guard block comment that must not be denylisted at all\n"
        'Match exec "true"\n    ProxyCommand /bin/false\n\nHost *\n    User svcuser\n\n'
        f"# ===== GROUP: {PLANTED_GROUP} =====\n# {PLANTED_TEXT}\n"
        f"Host {PLANTED} {PLANTED_ALIAS} {PLANTED_IP}\n    HostName {PLANTED_IP}\n    User {PLANTED_USER}\n",
        encoding="utf-8",
    )
    (src / "ssh-sudo").write_text(
        "import os\nHOSTS = {\n"
        f'    "{PLANTED_SECRET}": ("{PLANTED}", "{PLANTED_ALIAS}", "{PLANTED_IP}"),\n'
        "}\nPASSWORD_LOGIN = set()\n",
        encoding="utf-8",
    )
    (src / "Server-Groups.md").write_text(
        f"# Groups\n\n## {PLANTED_GROUP}\n\n{PLANTED_TEXT}\n\n"
        "| Host | IP | User | Access | Role/Status |\n|---|---|---|---|---|\n"
        f"| {PLANTED} | {PLANTED_IP} | {PLANTED_USER} | ssh | node |\n\n"
        f"### {PLANTED}\n\nMAC {PLANTED_MAC}\n\n## development\n",
        encoding="utf-8",
    )
    return [str(p) for p in sorted(src.iterdir())]


def test_build_extracts_real_terms_and_writes_0600(lg, tmp_path, capsys):
    out = tmp_path / "checks" / "denylist.txt"
    rc = lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(out)])
    assert rc == 0
    terms = out.read_text(encoding="utf-8").splitlines()
    for value in (
        PLANTED,
        PLANTED_ALIAS,
        PLANTED_IP,
        PLANTED_MAC,
        PLANTED_USER,
        PLANTED_GROUP,
        PLANTED_MODEL,
    ):
        assert value.lower() in terms, value
    assert PLANTED_SECRET.lower() in terms
    assert any(PLANTED_GROUP in t and " " in t for t in terms), "4-word shingle of the owner text missing"
    assert stat.S_IMODE(out.stat().st_mode) == 0o600


def test_build_allowlist_keeps_dictionary_and_synthetic_names(lg, tmp_path):
    out = tmp_path / "denylist.txt"
    lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(out)])
    terms = set(out.read_text(encoding="utf-8").splitlines())
    for allowed in ("node-a", "node-b", "development", "locked", "svcuser", "example-review", "owner", "node"):
        assert allowed not in terms, allowed
    assert not any("guard block comment" in t for t in terms)


def test_build_free_form_positions_skip_plain_words_but_names_stay_strict(lg, tmp_path):
    src = tmp_path / "src"
    src.mkdir()
    (src / "registry.yaml").write_text(
        'hosts:\n  - name: "media-server"\n    unlocked_for: "read-only"\n'
        f'    task: "per"\n    aliases: ["{PLANTED_ALIAS}"]\n',
        encoding="utf-8",
    )
    (src / "Server-Groups.md").write_text(
        "## Secret values per host\n\n| Host | IP | User | Access | Role |\n|---|---|---|---|---|\n"
        f"| {PLANTED} | 192.0.2.9 | {PLANTED_USER} | read-only | quux-only |\n",
        encoding="utf-8",
    )
    out = tmp_path / "denylist.txt"
    assert lg.main(["build", "--from", *[str(p) for p in sorted(src.iterdir())], "--out", str(out)]) == 0
    terms = set(out.read_text(encoding="utf-8").splitlines())
    for plain in ("read-only", "per", "secret", "values"):
        assert plain not in terms, plain
    for strict in ("media-server", PLANTED_ALIAS, PLANTED, PLANTED_USER, "quux-only"):
        assert strict.lower() in terms, strict


def test_build_prints_counts_only(lg, tmp_path, capsys):
    out = tmp_path / "denylist.txt"
    lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(out)])
    printed = capsys.readouterr()
    text = (printed.out + printed.err).lower()
    for value in (PLANTED, PLANTED_ALIAS, PLANTED_IP, PLANTED_USER, PLANTED_GROUP, PLANTED_SECRET):
        assert value.lower() not in text
    assert "terms" in text


def test_build_refuses_output_inside_a_git_work_tree(lg, tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".git").mkdir()
    target = repo / "sub" / "denylist.txt"
    rc = lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(target)])
    assert rc == 2
    assert not target.exists()


# ---------------------------------------------------------------- scan core


def test_scan_reports_location_and_index_never_the_term(lg):
    terms = ["abcd", PLANTED]
    matcher = lg.Matcher(terms)
    hits = list(
        matcher.scan_lines("docs/x.md", ["clean line", f"see {PLANTED.upper()} here", "abcdef is fine"])
    )
    assert hits == [f"docs/x.md:2 term#{terms.index(PLANTED) + 1}"]
    assert PLANTED not in hits[0]


def test_scan_short_terms_match_whole_words_only(lg):
    matcher = lg.Matcher(["nas7"])
    assert list(matcher.scan_lines("f", ["nas7-backup"])) == ["f:1 term#1"]
    assert list(matcher.scan_lines("f", ["nas77", "xnas7"])) == []


def test_scan_shingles_ignore_whitespace_differences(lg):
    matcher = lg.Matcher(["nur fuer den " + "quuxfleet"])
    assert list(matcher.scan_lines("f", ["Nur  fuer\tden QUUXFLEET!"])) == ["f:1 term#1"]


# ---------------------------------------------------------------- hooks end to end


@pytest.fixture
def hooked_repo(lg, tmp_path):
    home = tmp_path / "home"
    home.mkdir()
    env = _git_env(home)
    repo = tmp_path / "work"
    repo.mkdir()
    assert _run(["git", "init", "-q", "-b", "main", str(repo)], tmp_path, env).returncode == 0
    denylist = tmp_path / "checks" / "denylist.txt"
    denylist.parent.mkdir()
    denylist.write_text(f"{PLANTED}\n{PLANTED_ALIAS}\n", encoding="utf-8")
    os.chmod(denylist, 0o600)
    assert lg.main(["install-hooks", "--repo", str(repo), "--denylist", str(denylist)]) == 0
    (repo / "README.md").write_text("start\n", encoding="utf-8")
    _run(["git", "add", "README.md"], repo, env)
    assert _run(["git", "commit", "-q", "-m", "init"], repo, env).returncode == 0
    return repo, env, denylist


def test_hooks_are_executable_and_untracked(hooked_repo):
    repo, env, _ = hooked_repo
    for name in ("pre-commit", "commit-msg", "pre-push"):
        hook = repo / ".git" / "hooks" / name
        assert os.access(hook, os.X_OK), name
    assert _run(["git", "ls-files"], repo, env).stdout.split() == ["README.md"]


def test_pre_commit_refuses_planted_term_in_staged_file(hooked_repo):
    repo, env, _ = hooked_repo
    (repo / "notes.md").write_text(f"host {PLANTED}\n", encoding="utf-8")
    _run(["git", "add", "notes.md"], repo, env)
    res = _run(["git", "commit", "-q", "-m", "add notes"], repo, env)
    assert res.returncode != 0
    assert "notes.md:1 term#1" in res.stdout + res.stderr
    assert PLANTED not in res.stdout + res.stderr
    assert _run(["git", "log", "--oneline"], repo, env).stdout.count("\n") == 1


def test_commit_msg_refuses_planted_term_in_message(hooked_repo):
    repo, env, _ = hooked_repo
    (repo / "ok.md").write_text("clean\n", encoding="utf-8")
    _run(["git", "add", "ok.md"], repo, env)
    res = _run(["git", "commit", "-q", "-m", f"fix {PLANTED_ALIAS} config"], repo, env)
    assert res.returncode != 0
    assert "term#2" in res.stdout + res.stderr


def test_commit_msg_refuses_planted_term_in_branch_name(hooked_repo):
    repo, env, _ = hooked_repo
    _run(["git", "checkout", "-q", "-b", f"feat/{PLANTED}"], repo, env)
    (repo / "ok.md").write_text("clean\n", encoding="utf-8")
    _run(["git", "add", "ok.md"], repo, env)
    res = _run(["git", "commit", "-q", "-m", "clean message"], repo, env)
    assert res.returncode != 0


def test_plain_english_group_words_pass_the_hooks(hooked_repo):
    repo, env, _ = hooked_repo
    (repo / "requirements.md").write_text("development dependencies for media storage\n", encoding="utf-8")
    _run(["git", "add", "requirements.md"], repo, env)
    res = _run(["git", "commit", "-q", "-m", "development dependencies"], repo, env)
    assert res.returncode == 0, res.stdout + res.stderr


def test_pre_push_refuses_planted_term_in_pushed_range(hooked_repo, tmp_path):
    repo, env, _ = hooked_repo
    remote = tmp_path / "remote.git"
    _run(["git", "init", "-q", "--bare", str(remote)], tmp_path, env)
    _run(["git", "remote", "add", "origin", str(remote)], repo, env)
    assert _run(["git", "push", "-q", "origin", "main"], repo, env).returncode == 0
    (repo / "leak.md").write_text(f"{PLANTED}\n", encoding="utf-8")
    _run(["git", "add", "leak.md"], repo, env)
    assert _run(["git", "commit", "-q", "--no-verify", "-m", "bypass"], repo, env).returncode == 0
    res = _run(["git", "push", "-q", "origin", "main"], repo, env)
    assert res.returncode != 0
    assert "leak.md:1 term#1" in res.stdout + res.stderr
    head = _run(["git", "rev-parse", "HEAD"], repo, env).stdout.strip()
    stdin = f"refs/heads/main {head} refs/heads/main {'0' * 40}\n"
    hook = _run([str(repo / ".git" / "hooks" / "pre-push"), "origin", str(remote)], repo, env, stdin)
    assert hook.returncode == 1


def test_scan_tree_and_rev_range(lg, hooked_repo, capsys):
    repo, env, denylist = hooked_repo
    assert lg.main(["scan", "--denylist", str(denylist), "--tree", "--repo", str(repo)]) == 0
    (repo / "leak.md").write_text(f"x\n{PLANTED_ALIAS}\n", encoding="utf-8")
    # --tree scans tracked files only (what a push would publish)
    assert lg.main(["scan", "--denylist", str(denylist), "--tree", "--repo", str(repo)]) == 0
    _run(["git", "add", "leak.md"], repo, env)
    assert lg.main(["scan", "--denylist", str(denylist), "--tree", "--repo", str(repo)]) == 1
    _run(["git", "commit", "-q", "--no-verify", "-m", "bypass"], repo, env)
    assert (
        lg.main(["scan", "--denylist", str(denylist), "--rev-range", "HEAD~1..HEAD", "--repo", str(repo)])
        == 1
    )
    assert lg.main(["scan", "--denylist", str(denylist), "--rev-range", "HEAD~1", "--repo", str(repo)]) == 0
    assert PLANTED_ALIAS not in capsys.readouterr().out


def test_scan_refuses_missing_denylist(lg, tmp_path):
    assert lg.main(["scan", "--denylist", str(tmp_path / "nope.txt"), "--tree", "--repo", str(tmp_path)]) == 2


def test_staged_denylist_file_is_refused(hooked_repo):
    repo, env, _ = hooked_repo
    (repo / "denylist.txt").write_text("harmless\n", encoding="utf-8")
    _run(["git", "add", "-f", "denylist.txt"], repo, env)
    assert _run(["git", "commit", "-q", "-m", "oops"], repo, env).returncode != 0


# ---------------------------------------------------------------- check-no-real-values.sh


def _check_repo(tmp_path: Path, name: str, content: str):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = _git_env(home)
    repo = tmp_path / f"repo-{abs(hash(name + content))}"
    (repo / "scripts").mkdir(parents=True)
    shutil.copy2(CHECK_REAL, repo / "scripts" / "check-no-real-values.sh")
    _run(["git", "init", "-q", str(repo)], tmp_path, env)
    (repo / name).write_text(content, encoding="utf-8")
    _run(["git", "add", "-A"], repo, env)
    return _run(["bash", str(repo / "scripts" / "check-no-real-values.sh"), str(repo)], repo, env)


@pytest.mark.parametrize(
    "content",
    [
        "addr " + "10." + "1.2.3\n",
        "addr " + "172." + "20.1.5\n",
        "net " + "192.168." + "1.0/24\n",
        "mac " + ":".join(["b8", "27", "eb", "01", "02", "03"]) + "\n",
        "nfs " + "tower" + ".local\n",
        "secret " + "BOB" + "_SUDO_PASSWORD\n",
        "login " + "HOME_NAS" + "_SSH_PASSWORD\n",
        "host " + "mr-" + "pluto-server\n",
        "host " + "mr-" + "kitchen-device\n",
        "host " + "mr-" + "vault-nas\n",
    ],
)
def test_check_no_real_values_detects_planted_value(tmp_path, content):
    res = _check_repo(tmp_path, "planted.md", content)
    assert res.returncode == 1, res.stdout
    assert "planted.md:1" in res.stdout


def test_check_no_real_values_allows_synthetic_and_placeholders(tmp_path):
    content = (
        "doc 192.0.2.10 198.51.100.10 203.0.113.5 172.32.0.1 192.168.x.x <node-a-ip>\n"
        "mac 00:00:5e:00:53:01\n"
        "nas nasName.local and threading.local()\n"
        "MR_ALPHA_SUDO_PASSWORD MR_DELTA_SSH_PASSWORD EXAMPLE_SUDO_PASSWORD\n"
        "mr-alpha-server mr-gamma-nas mr-epsilon-device mr-omega-device mr-server-management node-a node-b\n"
        "uvicorn==0.56.0 version 110.0.0.1x\n"
    )
    res = _check_repo(tmp_path, "ok.md", content)
    assert res.returncode == 0, res.stdout


def test_check_no_real_values_passes_on_this_repo():
    res = _run(["bash", str(CHECK_REAL), str(ROOT)], None, {})
    assert res.returncode == 0, res.stdout


def test_leak_guard_cli_runs_under_stdlib_python(tmp_path):
    # Hooks run the guard with the interpreter recorded at install time; scan needs the stdlib only.
    # /usr/bin/python3 has no third-party packages; run_tool refuses -I (it would skip the guard).
    res = subproc.run_tool("python", [subproc.SYSTEM_PYTHON, "-s", str(LEAK_GUARD), "--help"], {}, tmp_path)
    assert res.returncode == 0
    assert "install-hooks" in res.stdout
