"""B1:a7: every requirements file has a fully pinned, hashed lock (pip install --require-hashes)."""

import re
from pathlib import Path

import pytest

REQ = Path(__file__).resolve().parent.parent / "requirements"
TOP_LEVEL = ("api", "cli-yaml", "dev", "ci-tools")  # ci-tools: the CI lint venv (B20:w4)


def _pins(path: Path) -> dict[str, str]:
    pins = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==([^\s;\\]+)", line)
        if m:
            pins[m.group(1).lower().replace("_", "-")] = m.group(2)
    return pins


def _lock_entries(path: Path) -> list[str]:
    """One string per requirement (continuation lines joined); comments dropped."""
    text = path.read_text(encoding="utf-8").replace("\\\n", " ")
    return [line.strip() for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")]


@pytest.mark.parametrize("name", TOP_LEVEL)
def test_every_locked_requirement_is_pinned_and_hashed(name):
    lock = REQ / f"{name}.lock"
    entries = [e for e in _lock_entries(lock) if not e.startswith("--")]
    assert entries, f"{lock.name} is empty"
    for entry in entries:
        assert re.match(r"^[A-Za-z0-9_.-]+(\[[^\]]*\])?==\S+", entry), entry
        assert re.search(r"--hash=sha256:[0-9a-f]{64}", entry), entry


@pytest.mark.parametrize("name", TOP_LEVEL)
def test_lock_matches_the_top_level_pins(name):
    top = _pins(REQ / f"{name}.txt")
    for included in re.findall(r"^-r (\S+)\.txt$", (REQ / f"{name}.txt").read_text(encoding="utf-8"), re.M):
        top.update(_pins(REQ / f"{included}.txt"))
    locked = _pins(REQ / f"{name}.lock")
    assert top, name
    for pkg, version in top.items():
        assert locked.get(pkg) == version, (pkg, version, locked.get(pkg))
