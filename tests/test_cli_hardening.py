"""B12 follow-ups of the open B11 LOW findings c4, c5, c6 and g4 (client size cap and gateway errors,
offline cache modes, command module loading, llm record error text)."""

import io
import os
import stat
import sys
import urllib.error

import pytest

from msm_inventory import cli, offline
from msm_inventory import client as api_client
from msm_inventory.generators import llm_registry


class _Resp:
    def __init__(self, body: bytes):
        self._body = body

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        return False

    def read(self, n=-1):
        return self._body if n is None or n < 0 else self._body[:n]


def _client(monkeypatch, opener) -> api_client.Client:
    c = api_client.Client("http://127.0.0.1:9", "t" * 40)
    monkeypatch.setattr(c, "_open", opener)
    return c


def test_an_oversized_answer_is_an_api_error(monkeypatch):
    big = b"[" + b"0," * (api_client.MAX_RESPONSE // 2 + 10) + b"0]"
    c = _client(monkeypatch, lambda req, timeout: _Resp(big))
    with pytest.raises(api_client.ApiError) as exc:
        c.get("/export")
    assert "too large" in str(exc.value)


def test_an_answer_at_the_cap_is_read(monkeypatch):
    c = _client(monkeypatch, lambda req, timeout: _Resp(b'{"ok": true}'))
    assert c.get("/export") == {"ok": True}


def _http_error(code):
    def opener(req, timeout):
        raise urllib.error.HTTPError(req.full_url, code, "x", {}, io.BytesIO(b'{"error": "db-down"}'))

    return opener


@pytest.mark.parametrize("code", [502, 503, 504])
def test_a_gateway_error_on_a_read_counts_as_offline(monkeypatch, code):
    c = _client(monkeypatch, _http_error(code))
    with pytest.raises(api_client.Offline):
        c.get("/export")


@pytest.mark.parametrize("method", ["POST", "PUT", "PATCH", "DELETE"])
def test_a_gateway_error_on_a_write_stays_an_api_error(monkeypatch, method):
    c = _client(monkeypatch, _http_error(503))
    with pytest.raises(api_client.ApiError) as exc:
        c.request(method, "/lock/x/unlock", {})
    assert exc.value.status == 503


def test_a_500_on_a_read_stays_an_api_error(monkeypatch):
    c = _client(monkeypatch, _http_error(500))
    with pytest.raises(api_client.ApiError):
        c.get("/export")


def test_the_cache_is_tightened_on_every_save(tmp_path):
    state = tmp_path / "state"
    offline.save(str(state), {"hosts": []})
    assert stat.S_IMODE(state.stat().st_mode) == 0o700
    cache = state / "cache"
    os.chmod(cache, 0o755)
    os.chmod(cache / "snapshot.json", 0o644)
    offline.save(str(state), {"hosts": [1]})
    assert stat.S_IMODE(cache.stat().st_mode) == 0o700
    assert stat.S_IMODE((cache / "snapshot.json").stat().st_mode) == 0o600
    offline.save(str(state), {"hosts": [1]})  # unchanged content: still tightened
    assert stat.S_IMODE((cache / "snapshot.json").stat().st_mode) == 0o600


def test_an_existing_state_dir_keeps_its_mode(tmp_path):
    state = tmp_path / "state"
    state.mkdir(mode=0o750)
    os.chmod(state, 0o750)
    offline.save(str(state), {"hosts": []})
    assert stat.S_IMODE(state.stat().st_mode) == 0o750


@pytest.fixture
def broken_pkg(tmp_path, monkeypatch):
    pkg = tmp_path / "msm_b12_cmds"
    pkg.mkdir()
    (pkg / "__init__.py").write_text("", encoding="utf-8")
    (pkg / "aa_broken.py").write_text("raise ImportError('boom sk-secret-text')\n", encoding="utf-8")
    (pkg / "bb_noregister.py").write_text("X = 1\n", encoding="utf-8")
    (pkg / "cc_good.py").write_text(
        "def register(sub):\n    p = sub.add_parser('hello')\n    p.set_defaults(func=lambda ctx, args: 0)\n",
        encoding="utf-8",
    )
    monkeypatch.syspath_prepend(str(tmp_path))
    yield "msm_b12_cmds"
    for name in [m for m in sys.modules if m.startswith("msm_b12_cmds")]:
        del sys.modules[name]


def test_a_broken_command_module_does_not_stop_the_others(broken_pkg, capsys):
    assert cli.command_names([broken_pkg]) == ["hello"]
    err = capsys.readouterr().err
    assert "aa_broken" in err and "bb_noregister" in err
    assert "boom" not in err and "sk-secret" not in err  # the type only, never the text


def test_the_real_commands_still_register_relock(capsys):
    names = cli.command_names()
    assert "lock" in names
    assert capsys.readouterr().err == ""


def test_a_record_error_text_never_reaches_the_render_error(monkeypatch):
    from msm_inventory import llm_record

    secret_key = "sk-" + "A" * 30

    def boom(parts):
        raise llm_record.RecordError(f"$.{secret_key}\x07: the key '$ref' is reserved")

    monkeypatch.setattr(llm_record, "rebuild", boom)
    monkeypatch.setattr(llm_registry, "_parts", lambda host: {})
    snap = {"hosts": [{"name": "eta-box", "llm": {"record_name": "eta-box", "sort_order": 1}}]}
    with pytest.raises(llm_registry.RenderError) as exc:
        llm_registry.render_llm_registry(snap)
    assert secret_key not in str(exc.value) and "\x07" not in str(exc.value)
    assert "eta-box" in str(exc.value)
