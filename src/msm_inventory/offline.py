"""Offline cache of the CLI (plan 1.7, 1.8): the last snapshot read from the API. Stdlib only.

save(state_dir, snapshot): <state_dir>/cache/snapshot.json (dir 0700, file 0600) through atomic.write, no
backup.
load(state_dir) -> (snapshot, saved_at "YYYY-MM-DDTHH:MM:SSZ") or None. Reads served from it are announced
with stale_notice() on stderr ("STALE: ..."). Writes are never queued here (offline write -> exit 4; the lock
queue lives in lockops, §1.7).
"""

from __future__ import annotations

import datetime as dt
import json
import os

from msm_inventory import atomic

__all__ = ["cache_path", "load", "save", "stale_notice"]


def cache_path(state_dir: str) -> str:
    return os.path.join(state_dir, "cache", "snapshot.json")


def save(state_dir: str, snapshot: dict) -> None:
    """B11:c5: a missing state_dir is created 0700; the cache dir (0700) and the file (0600) are tightened on
    every save - the cache is the full export, lock journal and authorization texts included."""
    path = cache_path(state_dir)
    if not os.path.isdir(state_dir):
        os.makedirs(state_dir, mode=0o700, exist_ok=True)
        os.chmod(state_dir, 0o700)
    os.makedirs(os.path.dirname(path), mode=0o700, exist_ok=True)
    os.chmod(os.path.dirname(path), 0o700)
    text = json.dumps(snapshot, ensure_ascii=False, sort_keys=True)
    atomic.write(path, text, state_dir=state_dir, artifact="cache", backup=False, new_mode=0o600)
    os.chmod(path, 0o600)


def load(state_dir: str | None) -> tuple[dict, str] | None:
    if not state_dir:
        return None
    path = cache_path(state_dir)
    try:
        with open(path, encoding="utf-8") as fh:
            snapshot = json.load(fh)
        mtime = os.stat(path).st_mtime
    except (OSError, ValueError):
        return None
    if not isinstance(snapshot, dict):
        return None
    saved = dt.datetime.fromtimestamp(mtime, dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ")
    return snapshot, saved


def stale_notice(saved_at: str) -> str:
    return f"STALE: the API is unreachable; showing the cached snapshot of {saved_at}"
