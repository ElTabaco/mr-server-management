"""Tests for scripts/leak-guard.py (plan 1.11) and scripts/check-no-real-values.sh.

Every "real-looking" value below is synthetic and assembled at run time (string concatenation), so
neither this file nor the repository contains a literal the CI real-value guard would flag.
"""

import importlib.util
import json
import os
import random
import re
import shutil
import stat
import string
import time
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
    for allowed in (
        "node-a",
        "node-b",
        "development",
        "locked",
        "svcuser",
        "example-review",
        "owner",
        "node",
    ):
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
    assert lg.main(["seal", "--denylist", str(denylist)]) == 0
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
        "mac " + ":".join(["00", "00", "00", "00", "00", "01"]) + "\n",
        "nfs " + "tower" + ".local\n",
        "secret " + "BOB" + "_SUDO_PASSWORD\n",
        "login " + "HOME_NAS" + "_SSH_PASSWORD\n",
        "host " + "mr-" + "pluto-server\n",
        "host " + "mr-" + "kitchen-device\n",
        "host " + "mr-" + "vault-nas\n",
        # B1:r8 anchored allow patterns and multi-label .local names
        "secret " + "XMR_ALPHA" + "_SUDO_PASSWORD\n",
        "secret " + "FOOEXAMPLE" + "_SSH_PASSWORD\n",
        "nfs " + "tower.home" + ".local\n",
        "nfs " + "foo.nasname" + ".local\n",
        # B1:a5 CGNAT and link-local
        "addr " + "100.64" + ".1.2\n",
        "addr " + "169.254" + ".10.1\n",
        # B3:r8 IPv6 unique local addresses (the fc00 /7 block)
        "addr " + "fd12:3456" + ":789a::1\n",
        "net " + "fc00" + "::/7\n",
        "addr [" + "fdab:cd" + "::42]:8080\n",
        # B18-D1: an NFS export directory below the srv-nfs export root (the owner's form) is never public
        "VALUES_FILE=" + "/srv/" + "nfs/export/app/values.yaml\n",
        "path " + "/srv/" + "nfs2\n",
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
        "lo mac 00:00:00:00:00:00 (B16:s1: the loopback MAC of a real survey)\n"
        "broadcast ff:ff:ff:ff:ff:ff (P2-D7 R13: no device's address)\n"
        "nas nasName.local and threading.local()\n"
        "MR_ALPHA_SUDO_PASSWORD MR_DELTA_SSH_PASSWORD EXAMPLE_SUDO_PASSWORD\n"
        "mr-alpha-server mr-gamma-nas mr-epsilon-device mr-omega-device mr-server-management node-a node-b\n"
        "uvicorn==0.56.0 version 110.0.0.1x 100.63.1.1 100.128.0.1\n"
        "doc 2001:db8::1 fe80::1 sha fdc0ffee feed: fd0 abcfd00::1\n"
        "MR_ALPHA_SUDO_PASSWORD,MR_BETA_SSH_PASSWORD (EXAMPLE_SSH_PASSWORD)\n"
        "nfs nasName.local:/volumeUSBX /srv/www /var/srv/nfsx-docs\n"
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


# ---------------------------------------------------------------- B1 rework: diff parsing (r1)


def _diff(*added: str) -> str:
    body = "".join(f"+{line}\n" for line in added)
    return (
        "diff --git a/f.md b/f.md\nindex 0000000..1111111 100644\n--- a/f.md\n+++ b/f.md\n"
        f"@@ -0,0 +1,{len(added)} @@\n{body}"
        "diff --git a/g.md b/g.md\nnew file mode 100644\n--- /dev/null\n+++ b/g.md\n@@ -0,0 +1 @@\n+clean\n"
    )


def test_diff_parser_scans_added_lines_that_start_with_plus(lg):
    matcher = lg.Matcher([PLANTED, PLANTED_ALIAS + "-x"])
    hits = lg.scan_diff(matcher, _diff("++ " + PLANTED, "+++" + PLANTED_ALIAS + "-x", "-- removed?", "ok"))
    assert hits == ["f.md:1 term#1", "f.md:2 term#2"]
    assert [p for p, _, _ in lg.added_lines(_diff("++ a"))] == ["f.md", "g.md"]


def test_pre_commit_refuses_term_on_a_line_that_starts_with_plus(hooked_repo):
    repo, env, _ = hooked_repo
    (repo / "notes.md").write_text(f"++ {PLANTED}\n", encoding="utf-8")
    _run(["git", "add", "notes.md"], repo, env)
    res = _run(["git", "commit", "-q", "-m", "plus line"], repo, env)
    assert res.returncode != 0
    assert "notes.md:1 term#1" in res.stdout + res.stderr


# ---------------------------------------------------------------- B1 rework: fail closed (a1)


@pytest.mark.parametrize("content", ["", "\n  \n\t\n"])
def test_scan_fails_closed_on_empty_or_blank_denylist(lg, tmp_path, capsys, content):
    deny = tmp_path / "denylist.txt"
    deny.write_text(content, encoding="utf-8")
    assert lg.main(["scan", "--denylist", str(deny), "--tree", "--repo", str(tmp_path)]) == 2
    assert "empty" in capsys.readouterr().err


def test_build_refuses_to_write_zero_terms(lg, tmp_path):
    src = tmp_path / "notes.txt"
    src.write_text("nothing specific here\n", encoding="utf-8")
    out = tmp_path / "d" / "denylist.txt"
    assert lg.main(["build", "--from", str(src), "--out", str(out)]) == 2
    assert not out.exists()


def test_build_refuses_a_large_shrink_without_force(lg, tmp_path):
    out = tmp_path / "d" / "denylist.txt"
    assert lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(out)]) == 0
    before = out.read_bytes()
    small = tmp_path / "small" / "registry.yaml"
    small.parent.mkdir()
    small.write_text(f'hosts:\n  - name: "{PLANTED}"\n', encoding="utf-8")
    assert lg.main(["build", "--from", str(small), "--out", str(out)]) == 2
    assert out.read_bytes() == before
    assert lg.main(["build", "--from", str(small), "--out", str(out), "--force"]) == 0
    assert out.read_text(encoding="utf-8").splitlines() == [PLANTED]


def test_build_tightens_the_out_dir_and_seals_the_count(lg, tmp_path):
    d = tmp_path / "d"
    d.mkdir()
    os.chmod(d, 0o755)
    out = d / "denylist.txt"
    assert lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(out)]) == 0
    assert stat.S_IMODE(d.stat().st_mode) == 0o700
    seal = json.loads((d / "denylist.txt.seal").read_text(encoding="utf-8"))
    assert seal["terms"] == len(out.read_text(encoding="utf-8").splitlines())
    assert stat.S_IMODE((d / "denylist.txt.seal").stat().st_mode) == 0o600


def test_scan_fails_closed_when_a_sealed_denylist_changed(lg, tmp_path, capsys):
    out = tmp_path / "d" / "denylist.txt"
    assert lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(out)]) == 0
    out.write_text(out.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
    capsys.readouterr()
    assert lg.main(["scan", "--denylist", str(out), "--tree", "--repo", str(tmp_path)]) == 2
    assert "seal" in capsys.readouterr().err


def test_scan_fails_closed_when_the_seal_is_missing(lg, tmp_path, capsys):
    out = tmp_path / "d" / "denylist.txt"
    assert lg.main(["build", "--from", *_write_sources(tmp_path / "src"), "--out", str(out)]) == 0
    (tmp_path / "d" / "denylist.txt.seal").unlink()
    out.write_text(out.read_text(encoding="utf-8").splitlines()[0] + "\n", encoding="utf-8")
    capsys.readouterr()
    assert lg.main(["scan", "--denylist", str(out), "--tree", "--repo", str(tmp_path)]) == 2
    assert "seal" in capsys.readouterr().err


def test_seal_records_an_existing_denylist(lg, tmp_path):
    deny = tmp_path / "denylist.txt"
    deny.write_text(f"{PLANTED}\n{PLANTED_ALIAS}\n", encoding="utf-8")
    assert lg.main(["seal", "--denylist", str(deny)]) == 0
    assert json.loads((tmp_path / "denylist.txt.seal").read_text(encoding="utf-8"))["terms"] == 2


# ---------------------------------------------------------------- B1 rework: identities and tags (a2)


def test_pre_commit_refuses_planted_term_in_author_identity(hooked_repo):
    repo, env, _ = hooked_repo
    env = dict(env, GIT_AUTHOR_NAME=PLANTED)
    (repo / "ok.md").write_text("clean\n", encoding="utf-8")
    _run(["git", "add", "ok.md"], repo, env)
    res = _run(["git", "commit", "-q", "-m", "clean"], repo, env)
    assert res.returncode != 0
    out = res.stdout + res.stderr
    assert "identity" in out and PLANTED not in out


def test_rev_range_scan_covers_committer_identity(lg, hooked_repo, capsys):
    repo, env, denylist = hooked_repo
    env = dict(env, GIT_COMMITTER_EMAIL=f"{PLANTED_ALIAS}@example.invalid")
    (repo / "ok.md").write_text("clean\n", encoding="utf-8")
    _run(["git", "add", "ok.md"], repo, env)
    assert _run(["git", "commit", "-q", "--no-verify", "-m", "clean"], repo, env).returncode == 0
    capsys.readouterr()
    rc = lg.main(["scan", "--denylist", str(denylist), "--rev-range", "HEAD~1..HEAD", "--repo", str(repo)])
    assert rc == 1
    assert ":identity:" in capsys.readouterr().out


def test_pre_push_refuses_planted_term_in_annotated_tag(hooked_repo, tmp_path):
    repo, env, _ = hooked_repo
    remote = tmp_path / "remote.git"
    _run(["git", "init", "-q", "--bare", str(remote)], tmp_path, env)
    _run(["git", "remote", "add", "origin", str(remote)], repo, env)
    assert _run(["git", "push", "-q", "origin", "main"], repo, env).returncode == 0
    assert _run(["git", "tag", "-a", "v1", "-m", f"release for {PLANTED}"], repo, env).returncode == 0
    res = _run(["git", "push", "-q", "origin", "v1"], repo, env)
    assert res.returncode != 0
    assert "tag:" in res.stdout + res.stderr


# ---------------------------------------------------------------- B1 rework: hooks (r7)


def _plain_repo(tmp_path: Path):
    home = tmp_path / "home"
    home.mkdir(exist_ok=True)
    env = _git_env(home)
    repo = tmp_path / "plain"
    _run(["git", "init", "-q", str(repo)], tmp_path, env)
    deny = tmp_path / "checks" / "denylist.txt"
    deny.parent.mkdir(exist_ok=True)
    deny.write_text(f"{PLANTED}\n", encoding="utf-8")
    return repo, env, deny


def test_install_hooks_refuses_when_core_hooks_path_is_set(lg, tmp_path, capsys):
    repo, env, deny = _plain_repo(tmp_path)
    _run(["git", "config", "core.hooksPath", "githooks"], repo, env)
    assert lg.main(["install-hooks", "--repo", str(repo), "--denylist", str(deny)]) == 2
    assert "core.hooksPath" in capsys.readouterr().err
    assert not (repo / "githooks").exists()
    assert not (repo / ".git" / "hooks" / "pre-commit").exists()


def test_install_hooks_keeps_a_foreign_hook_unless_forced(lg, tmp_path):
    repo, env, deny = _plain_repo(tmp_path)
    hook = repo / ".git" / "hooks" / "pre-commit"
    hook.write_text("#!/bin/sh\necho mine\n", encoding="utf-8")
    assert lg.main(["install-hooks", "--repo", str(repo), "--denylist", str(deny)]) == 2
    assert hook.read_text(encoding="utf-8") == "#!/bin/sh\necho mine\n"
    assert lg.main(["install-hooks", "--repo", str(repo), "--denylist", str(deny), "--force"]) == 0
    assert (hook.parent / "pre-commit.pre-leak-guard").read_text(encoding="utf-8") == "#!/bin/sh\necho mine\n"
    assert "leak-guard" in hook.read_text(encoding="utf-8")
    # our own hooks are replaced without --force
    assert lg.main(["install-hooks", "--repo", str(repo), "--denylist", str(deny)]) == 0


def test_hooks_run_a_pinned_copy_outside_the_repo(hooked_repo):
    repo, _, denylist = hooked_repo
    body = (repo / ".git" / "hooks" / "pre-commit").read_text(encoding="utf-8")
    pinned = denylist.parent / "leak-guard.py"
    assert str(LEAK_GUARD) not in body
    assert str(pinned) in body
    assert pinned.read_bytes() == LEAK_GUARD.read_bytes()


def test_a_path_that_contains_a_term_is_reported_hashed(hooked_repo):
    repo, env, _ = hooked_repo
    (repo / f"{PLANTED}.md").write_text("clean\n", encoding="utf-8")
    _run(["git", "add", "-A"], repo, env)
    res = _run(["git", "commit", "-q", "-m", "clean"], repo, env)
    out = res.stdout + res.stderr
    assert res.returncode != 0
    assert "path#" in out and PLANTED not in out


# ---------------------------------------------------------------- B1 rework: matcher speed (a6)


def _reference_hits(terms: list[str], line: str) -> set[int]:
    """The original single-alternation regex matcher (slow, but the semantic reference)."""
    index: dict[str, int] = {}
    for i, t in enumerate(terms, start=1):
        norm = re.sub(r"\s+", " ", t.strip().lower())
        if norm:
            index.setdefault(norm, i)
    longs = sorted((t for t in index if len(t) >= 5), key=len, reverse=True)
    shorts = sorted((t for t in index if len(t) < 5), key=len, reverse=True)
    parts = []
    if longs:
        parts.append("|".join(re.escape(t) for t in longs))
    if shorts:
        parts.append(r"(?<![a-z0-9_])(?:" + "|".join(re.escape(t) for t in shorts) + r")(?![a-z0-9_])")
    rx = re.compile("|".join(f"(?:{p})" for p in parts))
    norm = re.sub(r"\s+", " ", line.lower())
    return {index[m.group(0)] for m in rx.finditer(norm)}


def _word(rnd: random.Random, lo: int = 5, hi: int = 12) -> str:
    return "".join(rnd.choice(string.ascii_lowercase) for _ in range(rnd.randint(lo, hi)))


def test_matcher_agrees_with_the_reference_regex(lg):
    rnd = random.Random(11)
    terms = [_word(rnd) + "-" + _word(rnd, 2, 4) for _ in range(60)]
    terms += ["nas7", "ab1", " ".join(_word(rnd, 3, 6) for _ in range(4)), PLANTED_IP]
    matcher = lg.Matcher(terms)
    for _ in range(300):
        planted = rnd.sample(terms, 3)
        filler = [_word(rnd, 1, 8) for _ in range(rnd.randint(3, 20))]
        pieces = filler + [p.upper() if rnd.random() < 0.3 else p for p in planted]
        rnd.shuffle(pieces)
        line = rnd.choice(["", "x", "_", " ", "\t"]).join(pieces) + rnd.choice(
            ["", "nas77", "xnas7", " nas7."]
        )
        assert set(matcher.hits_in(line)) >= _reference_hits(terms, line), line


def test_matcher_scans_one_megabyte_under_two_seconds(lg):
    rnd = random.Random(7)
    terms = [_word(rnd) + "-" + _word(rnd) for _ in range(3000)]
    terms += [" ".join(_word(rnd, 3, 8) for _ in range(4)) for _ in range(1500)]
    terms += [_word(rnd, 3, 4) + str(n) for n in range(50)]
    matcher = lg.Matcher(terms)
    lines = [" ".join(_word(rnd, 2, 10) for _ in range(150))[:1000] for _ in range(50)] * 20
    assert sum(len(line) for line in lines) >= 1_000_000 - 1000
    lines[500] = lines[500][:400] + " " + terms[42] + " " + lines[500][400:]
    start = time.perf_counter()
    found = [matcher.hits_in(line) for line in lines]
    elapsed = time.perf_counter() - start
    assert 43 in found[500]
    assert elapsed < 2.0, f"{elapsed:.2f}s per MB"


def test_build_takes_literal_terms_from_a_terms_file(lg, tmp_path):
    """B18-D1: deploy-time values that no live source file carries (the NFS export directory) are kept in a
    local `*.terms` file (one literal term per line, `#` comments) that `build --from` reads as is, so a
    rebuild of the denylist never drops them."""
    terms_file = tmp_path / "src" / "deploy.terms"
    terms_file.parent.mkdir()
    terms_file.write_text(
        "# deploy values (local only)\n\nexample/export/Root-Dir\n  other/path-x  \n", encoding="utf-8"
    )
    out = tmp_path / "checks" / "denylist.txt"
    assert lg.main(["build", "--from", str(terms_file), "--out", str(out)]) == 0
    assert out.read_text(encoding="utf-8").splitlines() == ["example/export/root-dir", "other/path-x"]
