"""Smoke test: both packages import from src/ without any PYTHONPATH (pyproject pythonpath)."""

import importlib


def test_packages_import_from_src():
    for name in ("msm_api", "msm_inventory"):
        module = importlib.import_module(name)
        assert str(module.__file__).replace("\\", "/").endswith(f"src/{name}/__init__.py")
        assert isinstance(module.__version__, str)
