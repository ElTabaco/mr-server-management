"""Smoke test: both packages import from src/ without any PYTHONPATH (pyproject pythonpath)."""

import importlib


def test_packages_import_from_src():
    for name in ("msm_api", "msm_inventory"):
        module = importlib.import_module(name)
        assert str(module.__file__).replace("\\", "/").endswith(f"src/{name}/__init__.py")
        assert isinstance(module.__version__, str)


def test_the_release_version_is_one_value_everywhere():
    """P2-D7: the next image tag vX.Y.Z equals pyproject, both packages and the OpenAPI document
    (P2-D8: 0.2.0; P2-D9: 0.2.1; I14: 0.2.2)."""
    import json
    import re
    from pathlib import Path

    repo = Path(__file__).resolve().parent.parent
    pyproject = re.search(r'(?m)^version = "([^"]+)"$', (repo / "pyproject.toml").read_text(encoding="utf-8"))
    openapi = json.loads((repo / "docs" / "openapi.json").read_text(encoding="utf-8"))["info"]["version"]
    versions = {importlib.import_module(n).__version__ for n in ("msm_api", "msm_inventory")}
    assert versions == {pyproject.group(1)} == {openapi} == {"0.2.2"}
