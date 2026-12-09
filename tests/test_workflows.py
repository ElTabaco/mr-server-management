"""B20 rework: the GitHub workflows' supply chain and races, statically (B20:w1-w4).

w1: every `uses:` names a full 40-hex commit SHA with the version tag as a trailing comment (a tag can move).
w2: PostgreSQL readiness is probed over TCP inside the container: the image's init-time temporary server
    listens on the unix socket only, so a socket probe can return while that server is about to shut down.
w3: a pull request build never holds a `packages: write` token; only the push job (main / release tags) does.
w4: the CI tools are checked against sha256 values pinned in the workflow (not only against a checksum file
    of the same release), the tools venv installs from a hashed lock, and validate.sh reads the CRD schemas
    from a pinned CRDs-catalog commit.
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
WF = REPO / ".github" / "workflows"
WORKFLOWS = ("validate.yml", "check-secrets.yml", "image.yml")
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$")
PINNED = re.compile(r"^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:/[A-Za-z0-9_./-]+)?@[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"^\s+#\s*v\d+\.\d+\.\d+\s*$")
SHA256 = re.compile(r"^[0-9a-f]{64}$")


def _text(name: str) -> str:
    return (WF / name).read_text(encoding="utf-8")


def _doc(name: str) -> dict:
    return yaml.load(_text(name), Loader=yaml.BaseLoader)  # BaseLoader: `on` stays a string key


def _uses_lines() -> list[tuple[str, str, str]]:
    out = []
    for name in WORKFLOWS:
        for line in _text(name).splitlines():
            m = USES.match(line)
            if m:
                out.append((name, m.group(1), m.group(2)))
    return out


def test_the_workflows_use_actions():
    assert len(_uses_lines()) >= 7


@pytest.mark.parametrize("name,ref,rest", _uses_lines())
def test_every_action_is_pinned_to_a_commit_sha_with_its_version(name, ref, rest):
    assert PINNED.match(ref), f"{name}: {ref} is not owner/repo@<40 hex commit>"
    assert VERSION_COMMENT.match(rest), f"{name}: {ref} lacks the trailing `# vX.Y.Z` comment"


def test_one_action_is_pinned_to_one_sha_everywhere():
    seen: dict[str, set[str]] = {}
    for _name, ref, _rest in _uses_lines():
        action, _, sha = ref.partition("@")
        seen.setdefault(action, set()).add(sha)
    assert {a: s for a, s in seen.items() if len(s) > 1} == {}


def test_postgres_readiness_is_probed_over_tcp_before_createdb():
    lines = [ln.strip() for ln in _text("validate.yml").splitlines()]
    probes = [ln for ln in lines if "pg_isready" in ln]
    assert len(probes) >= 2, probes
    for probe in probes:
        assert "-h 127.0.0.1" in probe, probe
    created = [i for i, ln in enumerate(lines) if "createdb" in ln]
    assert created and min(created) > max(i for i, ln in enumerate(lines) if "pg_isready" in ln)


def _jobs(name: str) -> dict:
    return _doc(name)["jobs"]


def test_no_pull_request_job_holds_a_package_write_token():
    doc = _doc("image.yml")
    assert "pull_request" in doc["on"]
    jobs = doc["jobs"]
    writers = {j: job for j, job in jobs.items() if (job.get("permissions") or {}).get("packages") == "write"}
    assert writers, "the push job needs packages: write"
    for jname, job in writers.items():
        cond = job.get("if", "")
        assert "github.event_name == 'push'" in cond, f"{jname}: packages: write without a push-only if"
    builders = {j: job for j, job in doc["jobs"].items() if j not in writers}
    assert builders, "a pull request still needs a build job"
    for jname, job in builders.items():
        assert (job.get("permissions") or {}).get("packages") in (None, "read"), jname
        assert "github.event_name == 'pull_request'" in job.get("if", ""), jname


def test_the_push_job_still_pushes_only_through_image_version():
    text = _text("image.yml")
    assert "scripts/image-version.sh" in text
    assert "latest" not in re.sub(r"#.*", "", text).replace("ubuntu-latest", "")


TOOLS = ("HELM", "KUBECONFORM", "HADOLINT", "ACTIONLINT")


@pytest.mark.parametrize("tool", TOOLS)
def test_each_ci_tool_is_checked_against_a_pinned_sha256(tool):
    doc = _doc("validate.yml")
    value = doc["env"].get(f"{tool}_SHA256", "")
    assert SHA256.match(value), f"{tool}_SHA256 missing or not a sha256"
    run = "\n".join(s.get("run", "") for s in doc["jobs"]["validate"]["steps"])
    assert f"${{{tool}_SHA256}}" in run or f"${tool}_SHA256" in run, f"{tool}_SHA256 is never checked"


def test_no_ci_tool_trusts_a_checksum_file_of_the_same_release():
    run = "\n".join(s.get("run", "") for s in _doc("validate.yml")["jobs"]["validate"]["steps"])
    for name in ('sha256sum"', "CHECKSUMS", "checksums.sha256", "checksums.txt"):
        assert name not in run, name


def test_the_tools_venv_installs_from_a_hashed_lock():
    run = "\n".join(s.get("run", "") for s in _doc("validate.yml")["jobs"]["validate"]["steps"])
    assert re.search(r"--require-hashes -r \S*requirements/ci-tools\.lock", run)
    assert "yamllint==" not in run and "shellcheck-py==" not in run


def test_repo_paths_after_a_cd_are_anchored_at_the_workspace():
    """T56 CI round 1: the tools step cds to $RUNNER_TEMP, so a relative repo path no longer resolves."""
    for step in _doc("validate.yml")["jobs"]["validate"]["steps"]:
        lines = step.get("run", "").splitlines()
        cds = [i for i, ln in enumerate(lines) if re.search(r"(^|[;&|]\s*)cd\s", ln.strip())]
        if not cds:
            continue
        for ln in lines[cds[0] + 1 :]:
            for path in re.findall(r"(\S*(?:requirements|scripts|kubernetes)/\S+)", ln):
                assert path.startswith('"$GITHUB_WORKSPACE/'), (
                    f"{step.get('name')}: {path} is relative after cd"
                )


def test_validate_sh_reads_crd_schemas_from_a_pinned_catalog_commit():
    text = (REPO / "scripts" / "validate.sh").read_text(encoding="utf-8")
    urls = re.findall(r"https://raw\.githubusercontent\.com/datreeio/CRDs-catalog/([^/]+)/", text)
    assert urls, "the CRDs-catalog schema location is gone"
    for ref in urls:
        assert re.fullmatch(r"[0-9a-f]{40}", ref), ref


def test_the_validate_step_hands_the_smoke_migrate_its_admin_password():
    """T56 CI round 2: msm_api.migrate requires MSM_DB_ADMIN_PASSWORD (PGPASSFILE alone is refused as missing
    configuration), so the image-layout smoke inside validate.sh needs it. It is read from the 0600 pgpass
    file into the step's environment (never argv, never $GITHUB_ENV: the test suite must not inherit it)."""
    steps = _doc("validate.yml")["jobs"]["validate"]["steps"]
    step = next(s for s in steps if "scripts/validate.sh" in s.get("run", ""))
    run = step["run"]
    assert re.search(r'^MSM_DB_ADMIN_PASSWORD="\$\(cut -d: -f5- "\$RUNNER_TEMP/pgpass"\)"$', run, re.M), run
    assert re.search(r"^export MSM_DB_ADMIN_PASSWORD$", run, re.M), run
    assert "MSM_DB_ADMIN_PASSWORD" not in "".join(s.get("run", "") for s in steps if s is not step)
    assert "MSM_DB_ADMIN_PASSWORD" not in str(step.get("env", {}))
