"""Shared tmp layout of the installer tests (T60): a "live-like" tree under tmp with the 5 artifacts, the stub
tools in place of the owner's originals, config C and a fake `hermes` binary. Nothing here touches a live
path; every spawn goes through run_tool (kind installer / server-lock / stub)."""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import sys
import threading
from pathlib import Path

from subproc import REPO, run_tool

INSTALLER = REPO / "hermes" / "install.py"
FIX = REPO / "tests" / "fixtures" / "synthetic"
STUBS = REPO / "tests" / "fixtures" / "stubs"
ALPHA, GAMMA = "mr-alpha-server", "mr-gamma-nas"
ART_FILES = {
    "ssh_config": "ssh_config",
    "ssh_sudo": "ssh-sudo",
    "llm_registry": "servers.yaml",
    "server_groups": "Server-Groups.md",
}

FAKE_HERMES = """#!{python}
import json, os, sys
here = os.path.dirname(os.path.realpath(__file__))
store, log = os.path.join(here, "fake-hermes.jobs.json"), os.path.join(here, "fake-hermes.log")
with open(log, "a", encoding="utf-8") as fh:
    fh.write(" ".join(sys.argv[1:]) + "\\n")
jobs = json.load(open(store, encoding="utf-8")) if os.path.exists(store) else []
args = sys.argv[1:]
fmt = os.path.join(here, "fake-hermes.format")
if args[:2] == ["cron", "list"] and os.path.exists(fmt) and open(fmt).read().strip() == "blocks":
    # the layout of the real `hermes cron list`: a box header, then one block per job - `<id> [state]` and
    # labelled lines; a no-agent job shows its NAME and SCRIPT file, never a command text (B15:i4)
    print()
    print("\u250c" + "\u2500" * 40 + "\u2510")
    print("\u2502  Scheduled Jobs (" + str(len(jobs)) + ": active)" + " " * 14 + "\u2502")
    print("\u2514" + "\u2500" * 40 + "\u2518")
    print()
    for j in jobs:
        print("  " + j["id"] + " [active]")
        print("    Name: " + j.get("name", "(none)"))
        print("    Schedule: every 15m")
        print("    Repeat: forever")
        print("    Next run: 2026-12-09T00:15:00+00:00")
        print("    Deliver: local")
        print("    Script: " + j.get("script", "(none)"))
        print("    Mode: no-agent")
        print()
    sys.exit(0)
if args[:2] == ["cron", "list"]:
    for j in jobs:
        print(j["id"] + "  every 15m  " + j["command"])
    sys.exit(0)
if args[:2] == ["cron", "remove"] and len(args) == 3:
    left = [j for j in jobs if j["id"] != args[2]]
    if len(left) == len(jobs):
        print("job not found", file=sys.stderr)
        sys.exit(1)
    json.dump(left, open(store, "w", encoding="utf-8"))
    sys.exit(0)
sys.exit(2)
"""


def relock_text(text: str, name: str) -> str:
    """The registry TEXT with host NAME LOCKED (unlocked_* null)."""
    block = text.index(f'  - name: "{name}"')
    end = text.index("  - name:", block + 1)
    part = text[block:end]
    for key in ("unlocked_for", "unlocked_by_text", "unlocked_at"):
        line = next(x for x in part.split("\n") if x.startswith("    " + key + ":"))
        part = part.replace(line, "    " + key + ": null")
    part = part.replace('state: "UNLOCKED"', 'state: "LOCKED"')
    return text[:block] + part + text[end:]


class Layout:
    def __init__(self, tmp: Path, all_locked: bool = True) -> None:
        self.tmp = tmp
        self.live = tmp / "live"
        self.lock = self.live / "lock"
        self.lock.mkdir(parents=True)
        for name in ART_FILES.values():
            shutil.copy(FIX / name, self.live / name)
        for name in ("registry.yaml", "audit.log"):
            shutil.copy(FIX / name, self.lock / name)
        if all_locked:
            reg = self.lock / "registry.yaml"
            reg.write_text(relock_text(reg.read_text(encoding="utf-8"), ALPHA), encoding="utf-8")
        self.bin = tmp / "bin"
        self.skill = tmp / "skill"
        self.bin.mkdir()
        self.skill.mkdir()
        self.server_lock = self.bin / "server-lock"
        self.server_registry = self.skill / "server-registry.py"
        shutil.copy(STUBS / "server-lock-core", self.server_lock)
        shutil.copy(STUBS / "server-registry-core.py", self.server_registry)
        self.server_lock.chmod(0o750)
        self.server_registry.chmod(0o640)
        self.state = tmp / "state"
        self.pre = tmp / "pre-switch" / "20261209T000000Z"
        self.prefix = tmp / "prefix"
        self.lib = tmp / "lib"
        self.config = tmp / "config.json"
        self.hermes = tmp / "hermes-bin" / "hermes"
        self.hermes.parent.mkdir()
        self.hermes.write_text(FAKE_HERMES.format(python=sys.executable), encoding="utf-8")
        self.hermes.chmod(0o700)
        self.write_config(allow_live_write=False)

    # ------------------------------------------------------------------ config
    def paths(self) -> dict:
        return {
            "ssh_config": str(self.live / "ssh_config"),
            "ssh_sudo": str(self.live / "ssh-sudo"),
            "lock_dir": str(self.lock),
            "llm_registry": str(self.live / "servers.yaml"),
            "server_groups": str(self.live / "Server-Groups.md"),
        }

    def write_config(self, allow_live_write: bool) -> None:
        body = {
            "state_dir": str(self.state),
            "paths": self.paths(),
            "allow_live_write": allow_live_write,
            "pre_switch_dir": str(self.pre),
        }
        self.config.write_text(json.dumps(body, indent=1) + "\n", encoding="utf-8")

    def config_doc(self) -> dict:
        return json.loads(self.config.read_text(encoding="utf-8"))

    # ------------------------------------------------------------------ files
    def artifacts(self) -> list[Path]:
        return [self.live / n for n in ART_FILES.values()] + [self.lock / "registry.yaml"]

    def tools(self) -> list[Path]:
        return [self.server_lock, self.server_registry]

    def snapshot(self) -> dict:
        """sha256 + mode of every artifact and tool, plus the names in the tool dirs."""
        out = {}
        for p in [*self.artifacts(), *self.tools()]:
            out[str(p)] = (hashlib.sha256(p.read_bytes()).hexdigest(), os.stat(p).st_mode & 0o7777)
        out["bin"] = sorted(os.listdir(self.bin))
        out["skill"] = sorted(os.listdir(self.skill))
        return out

    # ------------------------------------------------------------------ spawning
    def installer(self, args: list[str], env: dict | None = None):
        base = {"SERVER_LOCK_DIR": str(self.lock)}
        return run_tool(
            "installer", [sys.executable, str(INSTALLER), *args], {**base, **(env or {})}, self.tmp
        )

    def pre_switch_copy(self):
        return self.installer(
            [
                "--pre-switch-copy",
                str(self.pre),
                "--config",
                str(self.config),
                "--server-lock",
                str(self.server_lock),
                "--server-registry",
                str(self.server_registry),
            ]
        )

    def install(self, *extra: str, env: dict | None = None):
        args = ["--prefix", str(self.prefix), "--config", str(self.config), "--lib", str(self.lib)]
        return self.installer([*args, "--pre-switch", str(self.pre), *extra], env)

    def rollback(self, env: dict, authorization: str | None = "owner: undo the omega switch"):
        args = ["--rollback", "--pre-switch", str(self.pre), "--config", str(self.config)]
        args += ["--prefix", str(self.prefix), "--hermes-bin", str(self.hermes)]
        if authorization is not None:
            args += ["--authorization", authorization]
        return self.installer(args, env)

    def check(self, host: str):
        env = {"SERVER_LOCK_DIR": str(self.lock)}
        return run_tool("server-lock", [str(self.server_lock), "check", host], env, self.tmp)

    def hosts(self) -> list[str]:
        from msm_inventory.parsers import lock_registry

        reg = lock_registry.parse((self.lock / "registry.yaml").read_text(encoding="utf-8"))
        return [h["name"] for h in reg.hosts]


class Poller:
    """Polls that PATH is an executable regular file at every instant while the block runs."""

    def __init__(self, path: Path) -> None:
        self.path, self.misses, self.polls = str(path), 0, 0
        self._stop = threading.Event()
        self._thread = threading.Thread(target=self._run, daemon=True)

    def _run(self) -> None:
        while not self._stop.is_set():
            self.polls += 1
            if not (os.path.isfile(self.path) and os.access(self.path, os.X_OK)):
                self.misses += 1

    def __enter__(self):
        self._thread.start()
        return self

    def __exit__(self, *exc) -> None:
        self._stop.set()
        self._thread.join(10)
