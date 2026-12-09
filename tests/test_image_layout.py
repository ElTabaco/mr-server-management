"""T42A: image layout (plan 1.17, c2-a1; D9).

- docker/app-modules.txt is the ONLY list of repo paths copied into the image's /app; the Dockerfile's COPY
  sources (besides the hash-pinned requirements lock of the build stage) equal it, in order.
- Import closure: an AST walk from every msm_api module reaches only listed msm_inventory / msm_api files, and
  every third-party module it reaches is a runtime requirement (requirements/api.lock).
- The base image is python:3.14-slim-trixie pinned by digest in every stage; the image runs as uid 10001;
  .dockerignore admits exactly the build context; hadolint is clean (when the binary is available).
- scripts/image-layout-smoke.sh builds $tmp/app from the list and runs migrate + uvicorn from that tree only
  (`python -I`, read-only cwd) against a fresh local PostgreSQL, seeded with the synthetic dataset.
There is no container daemon here: the real image build runs in CI (T45/T55, image.yml).
"""

from __future__ import annotations

import ast
import json
import os
import re
import shlex
import shutil
import sys
from pathlib import Path

import pytest
from psycopg import conninfo
from subproc import REPO, run_tool

LIST = REPO / "docker" / "app-modules.txt"
DOCKERFILE = REPO / "Dockerfile"
DOCKERIGNORE = REPO / ".dockerignore"
LOCK = "requirements/api.lock"
SRC = REPO / "src"
FROM_RE = re.compile(r"FROM python:3\.14-slim-trixie@sha256:([0-9a-f]{64})(?: AS [a-z]+)?")


def modules_list(text: str | None = None) -> list[str]:
    text = LIST.read_text(encoding="utf-8") if text is None else text
    out = []
    for line in text.splitlines():
        entry = line.split("#", 1)[0].strip()
        if entry:
            out.append(entry)
    return out


def _instructions(text: str) -> list[tuple[str, list[str]]]:
    joined = re.sub(r"\\\n", " ", text)
    out = []
    for line in joined.splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            word, _, rest = line.partition(" ")
            rest = rest.strip()
            out.append((word.upper(), json.loads(rest) if rest.startswith("[") else shlex.split(rest)))
    return out


def copies(text: str | None = None) -> list[tuple[list[str], str]]:
    """(sources, destination) of every COPY that reads the build context (no --from)."""
    text = DOCKERFILE.read_text(encoding="utf-8") if text is None else text
    out = []
    for word, args in _instructions(text):
        if word != "COPY" or any(a.startswith("--from") for a in args):
            continue
        plain = [a for a in args if not a.startswith("--")]
        out.append((plain[:-1], plain[-1]))
    return out


# ---------------------------------------------------------------- COPY == list


def test_the_copy_sources_equal_the_module_list():
    sources = [s for srcs, _dst in copies() for s in srcs]
    assert LOCK in sources
    assert [s for s in sources if s != LOCK] == modules_list()


def test_every_listed_path_lands_under_app_at_its_package_path():
    for srcs, dst in copies():
        if srcs == [LOCK]:
            continue
        assert len(srcs) == 1, srcs
        src = srcs[0]
        rel = src[len("src/") :] if src.startswith("src/") else src
        assert dst == f"/app/{rel}", (src, dst)
        assert (REPO / src).exists(), src


def test_the_list_has_no_tests_cli_or_live_tooling():
    for entry in modules_list():
        assert entry.startswith(("src/msm_api/", "src/msm_inventory/", "migrations/")), entry
        assert ".." not in entry and not entry.startswith("/")


# ---------------------------------------------------------------- import closure


def _module_file(dotted: str) -> Path | None:
    base = SRC.joinpath(*dotted.split("."))
    if base.with_suffix(".py").is_file():
        return base.with_suffix(".py")
    if (base / "__init__.py").is_file():
        return base / "__init__.py"
    return None


def _package_of(path: Path) -> str:
    rel = path.relative_to(SRC).with_suffix("")
    parts = list(rel.parts)
    if parts[-1] == "__init__":
        parts.pop()
        return ".".join(parts)
    return ".".join(parts[:-1])


def _imports(path: Path) -> tuple[set[str], set[str]]:
    """(own modules msm_api/msm_inventory, top-level third-party or stdlib names) imported by PATH."""
    own, other = set(), set()
    tree = ast.parse(path.read_text(encoding="utf-8"))
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            names = [a.name for a in node.names]
        elif isinstance(node, ast.ImportFrom):
            if node.level:
                base = _package_of(path).split(".")
                base = base[: len(base) - node.level + 1]
                module = ".".join([*base, node.module] if node.module else base)
            else:
                module = node.module or ""
            names = [module, *(f"{module}.{a.name}" for a in node.names)]
        else:
            continue
        for name in names:
            top = name.split(".")[0]
            if top in ("msm_api", "msm_inventory"):
                parts = name.split(".")
                for i in range(1, len(parts) + 1):  # every parent package is imported too
                    if _module_file(".".join(parts[:i])) is not None:
                        own.add(".".join(parts[:i]))
            elif top:
                other.add(top)
    return own, other


def closure() -> tuple[set[str], set[str]]:
    """(repo-relative files, third-party top-level modules) reachable from every msm_api module."""
    todo = [p for p in (SRC / "msm_api").rglob("*.py") if "__pycache__" not in p.parts]
    seen: set[Path] = set()
    third: set[str] = set()
    while todo:
        path = todo.pop()
        if path in seen:
            continue
        seen.add(path)
        own, other = _imports(path)
        third |= {m for m in other if m not in sys.stdlib_module_names and m != "__future__"}
        todo += [f for f in (_module_file(m) for m in own) if f is not None]
    return {str(p.relative_to(REPO)) for p in seen}, third


def closure_missing(listed: list[str]) -> list[str]:
    files, _third = closure()

    def covered(rel: str) -> bool:
        return any(rel == e or (e.endswith("/") and rel.startswith(e)) for e in listed)

    return sorted(f for f in files if not covered(f))


def test_the_import_closure_of_msm_api_is_listed():
    assert closure_missing(modules_list()) == []


def test_removing_llm_record_from_the_list_breaks_the_closure():
    listed = [e for e in modules_list() if e != "src/msm_inventory/llm_record.py"]
    assert "src/msm_inventory/llm_record.py" in closure_missing(listed)


def test_the_closure_imports_only_runtime_requirements():
    names = set()
    for line in (REPO / LOCK).read_text(encoding="utf-8").splitlines():
        m = re.match(r"([A-Za-z0-9_.-]+)==", line)
        if m:
            names.add(m.group(1).lower().replace("-", "_"))
    _files, third = closure()
    assert third, "the closure must reach fastapi, psycopg, ..."
    assert sorted(m for m in third if m.lower() not in names) == []


def test_every_listed_msm_inventory_file_is_reachable():
    """No dead weight: a listed msm_inventory file the API never imports does not belong in the image."""
    files, _third = closure()
    listed = [e for e in modules_list() if e.startswith("src/msm_inventory/")]
    assert sorted(e for e in listed if e not in files) == []


# ---------------------------------------------------------------- Dockerfile rules


def test_the_base_image_is_pinned_by_digest_in_every_stage_and_runs_as_10001():
    text = DOCKERFILE.read_text(encoding="utf-8")
    froms = [line for line in text.splitlines() if line.startswith("FROM ")]
    assert len(froms) >= 2  # multi-stage
    digests = set()
    for line in froms:
        m = FROM_RE.fullmatch(line)
        assert m, line
        digests.add(m.group(1))
    assert len(digests) == 1
    assert "latest" not in text
    instructions = _instructions(text)
    users = [args for word, args in instructions if word == "USER"]
    assert users and users[-1] == ["10001:10001"]
    runs = " ".join(" ".join(args) for word, args in instructions if word == "RUN")
    assert "--require-hashes" in runs and LOCK.split("/")[-1] in runs
    cmd = [args for word, args in instructions if word == "CMD"][-1]
    assert cmd[-2:] == ["-m", "msm_api.main"]


def test_dockerignore_admits_exactly_the_build_context():
    lines = [ln.strip() for ln in DOCKERIGNORE.read_text(encoding="utf-8").splitlines()]
    lines = [ln for ln in lines if ln and not ln.startswith("#")]
    assert lines[0] == "*"
    allowed = [ln[1:] for ln in lines if ln.startswith("!")]
    assert allowed == [LOCK, *modules_list()]
    assert "**/__pycache__" in lines[lines.index("!" + modules_list()[-1]) :]


def _hadolint() -> str | None:
    found = os.environ.get("HADOLINT") or shutil.which("hadolint")
    return found if found and os.access(found, os.X_OK) else None


def test_hadolint_is_clean(tmp_path):
    binary = _hadolint()
    if binary is None:
        if os.environ.get("CI"):  # B18-n2: CI installs hadolint - a missing one must fail, never skip
            pytest.fail("hadolint is required in CI (set HADOLINT=PATH)")
        pytest.skip("hadolint not installed here (set HADOLINT=PATH)")
    local = tmp_path / "hadolint"
    shutil.copy(binary, local)
    local.chmod(0o700)
    res = run_tool(
        "stub",
        [str(local), "--config", str(REPO / ".hadolint.yaml"), str(DOCKERFILE)],
        {"HOME": str(tmp_path)},
        tmp_path,
        cwd=tmp_path,
    )
    assert res.returncode == 0, res.stdout + res.stderr


# ---------------------------------------------------------------- /app smoke


def _smoke_env(dsn, tmp_path: Path) -> dict:
    """migrate/API env of the test database; a password only from the harness's 0600 passfile (CI), never
    printed (the smoke prints none)."""
    params = conninfo.conninfo_to_dict(str(dsn))
    env = {
        "MSM_DB_HOST": params["host"],
        "MSM_DB_PORT": str(params.get("port") or 5432),
        "MSM_DB_NAME": params["dbname"],
        "MSM_DB_ADMIN_USER": params["user"],
        "MSM_DB_ADMIN_PASSWORD": "unused-under-trust",
        "MSM_SMOKE_PYTHON": sys.executable,
        "HOME": str(tmp_path),
    }
    if params.get("passfile"):
        env["PGPASSFILE"] = params["passfile"]
        line = Path(params["passfile"]).read_text(encoding="utf-8").splitlines()[0]
        env["MSM_DB_ADMIN_PASSWORD"] = (
            re.split(r"(?<!\\):", line)[-1].replace("\\:", ":").replace("\\\\", "\\")
        )
    return env


def test_the_app_tree_migrates_and_serves_from_the_list_only(fresh_db, tmp_path):
    env = _smoke_env(fresh_db, tmp_path)
    work = tmp_path / "work"
    work.mkdir()
    script = REPO / "scripts" / "image-layout-smoke.sh"
    res = run_tool("bash", ["bash", str(script), str(work)], env, tmp_path, cwd=tmp_path, timeout=180)
    out = res.stdout + res.stderr
    assert res.returncode == 0, out
    for line in (
        "app tree: every msm_api module imports from the app tree only",
        "migrate: ok",
        "seed: 200",
        "GET /livez 200",
        "GET /docs 200",
        "GET /v1/export 200",
        "GET /v1/llm-registry 200",
        "image-layout-smoke: PASS",
    ):
        assert line in res.stdout, (line, out)
    app = work / "app"
    files = sorted(str(p.relative_to(app)) for p in app.rglob("*") if p.is_file())
    assert not [f for f in files if f.endswith(".pyc") or "tests" in f.split("/")]
    assert "msm_inventory/llm_record.py" in files and any(f.startswith("migrations/") for f in files)


def test_the_smoke_fails_when_a_needed_module_is_missing(fresh_db, tmp_path):
    """The runtime half of the closure rule: an app tree without llm_record.py cannot import msm_api."""
    lst = tmp_path / "app-modules.txt"
    lst.write_text(
        "\n".join(e for e in modules_list() if e != "src/msm_inventory/llm_record.py") + "\n",
        encoding="utf-8",
    )
    env = {**_smoke_env(fresh_db, tmp_path), "MSM_SMOKE_LIST": str(lst)}
    work = tmp_path / "work"
    work.mkdir()
    script = REPO / "scripts" / "image-layout-smoke.sh"
    res = run_tool("bash", ["bash", str(script), str(work)], env, tmp_path, cwd=tmp_path, timeout=180)
    assert res.returncode != 0
    assert "image-layout-smoke: FAIL" in res.stdout + res.stderr


# ---------------------------------------------------------------- B18:d1-d3 follow-ups


def test_no_floating_buildkit_frontend_is_pulled():
    """B18:d1: a `# syntax=` line pulls a frontend that runs with the build's privileges; none, or pinned."""
    for line in DOCKERFILE.read_text(encoding="utf-8").splitlines():
        if re.match(r"#\s*syntax\s*=", line, re.IGNORECASE):
            assert re.search(r"@sha256:[0-9a-f]{64}\s*$", line), "unpinned BuildKit frontend"


def test_the_runtime_venv_carries_no_pip():
    """B18:d2: the venv copied into the runtime stage is created without pip; the build stage's pip installs
    into it."""
    text = DOCKERFILE.read_text(encoding="utf-8")
    assert "python -m venv --without-pip /opt/venv" in text
    assert "/opt/venv/bin/pip" not in text
    assert "pip --python /opt/venv/bin/python install" in text
    runtime = text[text.index(" AS runtime") :]
    assert "rm -rf /usr/local/bin/pip* /usr/local/lib/python3.14/site-packages/pip" in runtime


def test_a_healthcheck_probes_livez_on_the_api_port():
    """B18:d3: outside Kubernetes (docker run, CI smoke) the image reports its health from /livez."""
    from msm_api.main import PORT

    lines = [ln for ln in DOCKERFILE.read_text(encoding="utf-8").splitlines() if ln.startswith("HEALTHCHECK")]
    assert len(lines) == 1
    assert f"http://127.0.0.1:{PORT}/livez" in lines[0] and "CMD [" in lines[0]
