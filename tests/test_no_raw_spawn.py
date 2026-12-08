"""T25: tests spawn processes only through tests/subproc.py (PG binaries: tests/pgharness.py)."""

import ast
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ALLOWED = {TESTS / "subproc.py", TESTS / "pgharness.py"}
SPAWN_MODULES = {"subprocess", "pty", "multiprocessing", "concurrent.futures.process"}
OS_SPAWN_PREFIXES = ("system", "popen", "exec", "spawn", "posix_spawn", "fork", "forkpty")
ASYNCIO_SPAWN = ("create_subprocess_exec", "create_subprocess_shell")


def find_raw_spawns(path: Path) -> list[str]:
    """Return 'line: what' for every spawn primitive used in PATH."""
    tree = ast.parse(path.read_text(encoding="utf-8"), filename=str(path))
    hits = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            hits += [f"{node.lineno}: import {a.name}" for a in node.names if a.name in SPAWN_MODULES]
        elif isinstance(node, ast.ImportFrom) and node.module:
            if node.module in SPAWN_MODULES:
                hits.append(f"{node.lineno}: from {node.module} import")
            elif node.module == "os":
                hits += [
                    f"{node.lineno}: from os import {a.name}"
                    for a in node.names
                    if a.name.startswith(OS_SPAWN_PREFIXES) or a.name == "*"
                ]
            elif node.module == "asyncio":
                hits += [
                    f"{node.lineno}: from asyncio import {a.name}"
                    for a in node.names
                    if a.name in ASYNCIO_SPAWN
                ]
        elif isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name):
            if node.value.id == "os" and node.attr.startswith(OS_SPAWN_PREFIXES):
                hits.append(f"{node.lineno}: os.{node.attr}")
            elif node.value.id == "asyncio" and node.attr in ASYNCIO_SPAWN:
                hits.append(f"{node.lineno}: asyncio.{node.attr}")
            elif node.value.id in ("subprocess", "pty"):
                hits.append(f"{node.lineno}: {node.value.id}.{node.attr}")
        elif isinstance(node, ast.Constant) and isinstance(node.value, str) and node.value in SPAWN_MODULES:
            parent_calls = [  # __import__("subprocess") / importlib.import_module("subprocess")
                c for c in ast.walk(tree) if isinstance(c, ast.Call) and node in c.args
            ]
            if parent_calls:
                hits.append(f"{node.lineno}: dynamic import of {node.value}")
    return sorted(set(hits))


def test_repo_tests_spawn_only_through_subproc():
    offenders = {}
    for path in sorted(TESTS.rglob("*.py")):
        if path in ALLOWED or "fixtures" in path.relative_to(TESTS).parts:
            continue
        hits = find_raw_spawns(path)
        if hits:
            offenders[str(path.relative_to(TESTS))] = hits
    assert offenders == {}


def test_planted_subprocess_run_is_flagged(tmp_path):
    planted = tmp_path / "test_planted.py"
    planted.write_text("import subprocess\n\ndef test_x():\n    subprocess.run(['true'])\n")
    hits = find_raw_spawns(planted)
    assert "1: import subprocess" in hits and "4: subprocess.run" in hits


def test_other_spawn_shapes_are_flagged(tmp_path):
    planted = tmp_path / "test_more.py"
    planted.write_text(
        "import os, asyncio, importlib\n"
        "from os import execv\n"
        "from subprocess import Popen\n"
        "os.system('x')\n"
        "os.posix_spawn('x', [], {})\n"
        "asyncio.create_subprocess_exec('x')\n"
        "importlib.import_module('subprocess')\n"
    )
    hits = find_raw_spawns(planted)
    for expected in (
        "2: from os import execv",
        "3: from subprocess import",
        "4: os.system",
        "5: os.posix_spawn",
        "6: asyncio.create_subprocess_exec",
        "7: dynamic import of subprocess",
    ):
        assert expected in hits, (expected, hits)


def test_harmless_os_use_is_not_flagged(tmp_path):
    planted = tmp_path / "test_ok.py"
    planted.write_text("import os\nos.environ.get('X')\nos.path.join('a')\nos.replace('a', 'b')\n")
    assert find_raw_spawns(planted) == []
