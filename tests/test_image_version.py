"""T42B: scripts/image-version.sh (plan 1.13, a5, D9) - the image tags of a commit.

    scripts/image-version.sh        (run in the repository; prints GITHUB_OUTPUT lines)

- HEAD carries exactly one tag vX.Y.Z -> version=X.Y.Z, push=true - refused (exit 1) when the registry already
  has X.Y.Z (a released version is never overwritten) or when the registry answer is not a clear 404;
- untagged main -> version=main-<sha>, tags main-<sha> and sha-<sha>, push=true (no registry call);
- any other ref (PR, feature branch) -> version=sha-<sha>, push=false (build only);
- a dirty tree (changes or untracked files) -> refused, exit 1; never a `latest` tag.
Every test runs in a tmp git repository against a fake registry on 127.0.0.1.
"""

from __future__ import annotations

import base64
import http.server
import json
import os
import threading
from pathlib import Path

import pytest
from subproc import REPO, run_tool

SCRIPT = REPO / "scripts" / "image-version.sh"
IMAGE = "ghcr.io/eltabaco/mr-server-management-api"


class _Registry(http.server.BaseHTTPRequestHandler):
    existing: set[str] = set()
    status: int | None = None  # a forced answer for manifests
    seen: list[str] = []
    basic: str | None = None  # when set, /token needs this Basic credential (like GHCR for a private package)

    def log_message(self, *_args):  # quiet
        return

    def _answer(self, code: int, body: bytes = b"") -> None:
        self.send_response(code)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def do_GET(self):  # noqa: N802
        self.seen.append(f"GET {self.path}")
        if self.path.startswith("/token"):
            if self.basic is not None and self.headers.get("Authorization") != f"Basic {self.basic}":
                return self._answer(403)  # GHCR: anonymous pull of a private or not yet existing package
            return self._answer(200, json.dumps({"token": "example-anonymous"}).encode())
        return self._answer(404)

    def do_HEAD(self):  # noqa: N802
        self.seen.append(f"HEAD {self.path}")
        if self.headers.get("Authorization") != "Bearer example-anonymous":
            return self._answer(401)
        tag = self.path.rsplit("/", 1)[-1]
        if self.status is not None:
            return self._answer(self.status)
        return self._answer(200 if tag in self.existing else 404)


@pytest.fixture
def registry():
    _Registry.existing, _Registry.status, _Registry.seen, _Registry.basic = set(), None, [], None
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Registry)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield _Registry, f"http://127.0.0.1:{server.server_address[1]}"
    server.shutdown()
    server.server_close()


def _env(tmp: Path, url: str, **extra) -> dict:
    return {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(tmp),
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.invalid",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.invalid",
        "LC_ALL": "C",
        "MSM_REGISTRY_URL": url,
        **extra,
    }


def _git(repo: Path, tmp: Path, env: dict, *args: str) -> str:
    res = run_tool("git", ["git", *args], env, tmp, cwd=repo)
    assert res.returncode == 0, res.stderr
    return res.stdout.strip()


@pytest.fixture
def repo(tmp_path, registry):
    _reg, url = registry
    env = _env(tmp_path, url)
    path = tmp_path / "repo"
    path.mkdir()
    _git(path, tmp_path, env, "init", "-q", "-b", "main")
    (path / "a.txt").write_text("a\n", encoding="utf-8")
    _git(path, tmp_path, env, "add", "a.txt")
    _git(path, tmp_path, env, "commit", "-q", "-m", "first")
    sha = _git(path, tmp_path, env, "rev-parse", "--short=12", "HEAD")
    return path, env, sha


def _version(repo: Path, tmp: Path, env: dict):
    res = run_tool("bash", ["bash", str(SCRIPT)], env, tmp, cwd=repo)
    lines = dict(line.split("=", 1) for line in res.stdout.splitlines() if "=" in line)
    return res, lines


def test_an_exact_release_tag_gives_x_y_z_after_the_registry_said_404(repo, registry, tmp_path):
    path, env, _sha = repo
    reg, _url = registry
    _git(path, tmp_path, env, "tag", "v1.2.3")
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 0, res.stderr
    assert out == {"version": "1.2.3", "tags": f"{IMAGE}:1.2.3", "push": "true"}
    assert "HEAD /v2/eltabaco/mr-server-management-api/manifests/1.2.3" in reg.seen


def test_untagged_main_gives_main_and_sha_tags_without_a_registry_call(repo, registry, tmp_path):
    path, env, sha = repo
    reg, _url = registry
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 0, res.stderr
    assert out == {"version": f"main-{sha}", "tags": f"{IMAGE}:main-{sha},{IMAGE}:sha-{sha}", "push": "true"}
    assert reg.seen == []


def test_another_branch_is_build_only(repo, tmp_path):
    path, env, sha = repo
    _git(path, tmp_path, env, "checkout", "-q", "-b", "feat/example")
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 0, res.stderr
    assert out == {"version": f"sha-{sha}", "tags": f"{IMAGE}:sha-{sha}", "push": "false"}


def test_the_ci_ref_wins_over_the_checkout(repo, tmp_path):
    """actions/checkout of a pull request is a detached HEAD; GITHUB_REF_* says what was pushed."""
    path, env, sha = repo
    res, out = _version(path, tmp_path, {**env, "GITHUB_REF_TYPE": "branch", "GITHUB_REF_NAME": "1/merge"})
    assert res.returncode == 0 and out["push"] == "false" and out["version"] == f"sha-{sha}"


@pytest.mark.parametrize("change", ["modified", "untracked", "staged"])
def test_a_dirty_tree_is_refused(repo, tmp_path, change):
    path, env, _sha = repo
    _git(path, tmp_path, env, "tag", "v1.2.3")
    if change == "modified":
        (path / "a.txt").write_text("b\n", encoding="utf-8")
    elif change == "untracked":
        (path / "new.txt").write_text("n\n", encoding="utf-8")
    else:
        (path / "a.txt").write_text("c\n", encoding="utf-8")
        _git(path, tmp_path, env, "add", "a.txt")
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 1 and "dirty" in res.stderr
    assert "version" not in out


def test_an_existing_release_tag_is_refused(repo, registry, tmp_path):
    path, env, _sha = repo
    reg, _url = registry
    reg.existing = {"1.2.3"}
    _git(path, tmp_path, env, "tag", "v1.2.3")
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 1 and "exists already" in res.stderr
    assert "version" not in out


@pytest.mark.parametrize("status", [500, 401, 403])
def test_an_unclear_registry_answer_fails_closed(repo, registry, tmp_path, status):
    path, env, _sha = repo
    reg, _url = registry
    reg.status = status
    _git(path, tmp_path, env, "tag", "v1.2.3")
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 1 and "version" not in out


def test_an_unreachable_registry_fails_closed(repo, tmp_path):
    path, env, _sha = repo
    _git(path, tmp_path, env, "tag", "v1.2.3")
    res, out = _version(path, tmp_path, {**env, "MSM_REGISTRY_URL": "http://127.0.0.1:9"})
    assert res.returncode == 1 and "version" not in out


@pytest.mark.parametrize("tag", ["v1.2", "v1.2.3-rc1", "1.2.3", "v01.2.3"])
def test_a_tag_push_that_is_no_release_tag_is_refused(repo, tmp_path, tag):
    path, env, _sha = repo
    _git(path, tmp_path, env, "tag", tag)
    res, out = _version(path, tmp_path, {**env, "GITHUB_REF_TYPE": "tag", "GITHUB_REF_NAME": tag})
    assert res.returncode == 1 and "version" not in out


def test_two_release_tags_on_one_commit_are_refused(repo, tmp_path):
    path, env, _sha = repo
    _git(path, tmp_path, env, "tag", "v1.2.3")
    _git(path, tmp_path, env, "tag", "v1.2.4")
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 1 and "version" not in out


def test_never_latest():
    text = SCRIPT.read_text(encoding="utf-8")
    assert "latest" not in text.replace("never `latest`", "")


def test_a_denied_anonymous_token_fails_closed_and_names_the_credential(repo, registry, tmp_path):
    """Real GHCR (checked 2026-12-09): the anonymous token of a package that is private or does not exist
    yet is 403 - the first release must authenticate (image.yml: MSM_REGISTRY_TOKEN = GITHUB_TOKEN with
    packages: read)."""
    path, env, _sha = repo
    reg, _url = registry
    reg.basic = base64.b64encode(b"example-user:example-registry-pass").decode()
    _git(path, tmp_path, env, "tag", "v0.1.0")
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 1 and "version" not in out and "MSM_REGISTRY_TOKEN" in res.stderr
    creds = {"MSM_REGISTRY_USER": "example-user", "MSM_REGISTRY_TOKEN": "example-registry-pass"}
    res, out = _version(path, tmp_path, {**env, **creds})
    assert res.returncode == 0, res.stderr
    assert out["version"] == "0.1.0" and out["push"] == "true"
    assert "example-registry-pass" not in res.stdout + res.stderr


# ---------------------------------------------------------------- B18:v1 / v2 follow-ups


def _argv_recording_curl(tmp: Path) -> tuple[Path, Path]:
    """A `curl` first on PATH that appends its argv (one arg per line) to a log, then runs the real curl."""
    import shutil

    real = shutil.which("curl")
    assert real, "curl missing"
    bindir = tmp / "fakebin"
    bindir.mkdir()
    log = tmp / "curl-argv.log"
    fake = bindir / "curl"
    fake.write_text(
        f"#!/bin/bash\nprintf '%s\\n' \"$@\" >> '{log}'\nexec '{real}' \"$@\"\n", encoding="utf-8"
    )
    fake.chmod(0o755)
    return bindir, log


def test_neither_the_credential_nor_the_pull_token_reaches_curls_argv(repo, registry, tmp_path):
    """B18:v1: /proc/<pid>/cmdline is readable by every process of the runner - the credential AND the pull
    token derived from it go to curl through --config on stdin only."""
    path, env, _sha = repo
    reg, _url = registry
    reg.basic = base64.b64encode(b"example-user:example-registry-pass").decode()
    bindir, log = _argv_recording_curl(tmp_path)
    _git(path, tmp_path, env, "tag", "v0.1.0")
    creds = {"MSM_REGISTRY_USER": "example-user", "MSM_REGISTRY_TOKEN": "example-registry-pass"}
    res, out = _version(path, tmp_path, {**env, **creds, "PATH": f"{bindir}:{env['PATH']}"})
    assert res.returncode == 0, res.stderr
    assert out["version"] == "0.1.0"
    argv = log.read_text(encoding="utf-8")
    assert argv.count("--config") == 2  # the token request and the manifest HEAD
    assert "example-registry-pass" not in argv and "example-anonymous" not in argv
    assert "Authorization" not in argv


@pytest.mark.parametrize("bad", ['pa"ss', "pa\\ss", "pa\nss", "pa\rss"])
def test_a_credential_that_would_break_the_curl_config_is_refused(repo, registry, tmp_path, bad):
    """B18:v2 (3): a double quote, backslash or line break could end the config line and add curl options."""
    path, env, _sha = repo
    _git(path, tmp_path, env, "tag", "v0.1.0")
    res, out = _version(
        path, tmp_path, {**env, "MSM_REGISTRY_USER": "example-user", "MSM_REGISTRY_TOKEN": bad}
    )
    assert res.returncode == 1 and "version" not in out
    assert "MSM_REGISTRY" in res.stderr and bad not in res.stderr


@pytest.mark.parametrize(
    "url", ["http://registry.example.invalid", "ftp://127.0.0.1", "http://127.0.0.1.example.invalid"]
)
def test_a_plain_http_registry_is_refused_unless_loopback(repo, tmp_path, url):
    """B18:v2 (4): the credential never travels in clear text; only a loopback test registry may use http."""
    path, env, _sha = repo
    _git(path, tmp_path, env, "tag", "v0.1.0")
    env = {
        **env,
        "MSM_REGISTRY_URL": url,
        "MSM_REGISTRY_USER": "example-user",
        "MSM_REGISTRY_TOKEN": "x" * 12,
    }
    res, out = _version(path, tmp_path, env)
    assert res.returncode == 1 and "version" not in out and "https" in res.stderr
