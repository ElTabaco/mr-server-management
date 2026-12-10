"""Regeneration of the five local artifacts (plan 1.7 rules 2/3/7, 1.8 c2-p2, D2; T32). Stdlib only.

generate(ctx, snapshot, selected, out_dir=None, adopt, overwrite, removals, renames) -> exit code renders the
selected artifacts (ARTIFACTS order) from a msm-snapshot/2:

--out-dir D   each artifact goes to D/<file name> (atomic, no backup, never a live path). ssh-sudo and
              Server-Groups need their current file as the template: D/<file> when present, else the
              configured path (read only). The lock registry goes through write_lock_registry on D (B10:m2):
              D/registry.yaml starts as a copy of the enforced local file when D has none, so the merge
              (rule 3) gives what --live would write. D must not be a configured artifact dir.
--live        each artifact goes to its configured path (config `paths`, allow_live_write = true, a state_dir;
              checked before anything is written by live_problem(), else exit 3):
              * ssh_config, ssh_sudo, llm_registry: on-disk sha256 != the one recorded in
                state_dir/generated.json (or nothing recorded) -> `hand-edit detected: <artifact>`, that
                artifact is refused (exit 1), the others continue; --overwrite-hand-edits writes anyway;
                --adopt first records the current files (the first switch, G14). A missing file has nothing to
                lose and is written.
              * lock_registry: never refused for an edit - generators.lock_registry.write_lock_registry holds
                the flock, re-reads the local file and merges (rule 3, LOCKED wins; hosts of the offline
                relock queue count as LOCKED), floors with allowed_removals = removals and renames (rule 7).
              * server_groups: refused only through its block markers (HandEditError; the prose around the
                blocks is the owner's, so no file hash); --overwrite-hand-edits replaces the edited blocks. A
                legacy table that differs from the database (LegacyTableDiffers, B12-F4) is refused with the
                remedy first (re-import, G12) and --overwrite-hand-edits named last, as lossy (P2-D5 R2).
              After every successful write the sha256 of the file now on disk is recorded.
Report: `<artifact>: written|unchanged` per artifact (stdout for generate, stderr after a write); a refusal is
one stderr line naming the artifact and the reason, never a value. Exit 0 / 1 (any refusal); a live-path
block (safety.LiveWriteBlocked) is raised through (CLI exit 97).

after_write(ctx, removals=(), renames=None) -> exit code, called once after every successful API write of a
CLI command: with allow_live_write -> generate all --live (report on stderr); else the notice
`not regenerated (allow_live_write=false)` and 0.
pending_relocks(state_dir) -> host names of the offline relock queue (state_dir/queue/relock.jsonl, one JSON
object with a "host" per line; lockops writes it).
"""

from __future__ import annotations

import hashlib
import json
import os
from collections.abc import Iterable, Mapping
from dataclasses import dataclass

from msm_inventory import atomic
from msm_inventory import client as api_client
from msm_inventory.generators import RenderError
from msm_inventory.generators.llm_registry import render_llm_registry, write_llm_registry
from msm_inventory.generators.lock_registry import write_lock_registry
from msm_inventory.generators.server_groups import (
    HandEditError,
    LegacyTableDiffers,
    render_server_groups,
    write_server_groups,
)
from msm_inventory.generators.ssh_config import render_ssh_config, write_ssh_config
from msm_inventory.generators.ssh_sudo import render_ssh_sudo, write_ssh_sudo

__all__ = ["ARTIFACTS", "CLI_NAMES", "HASH_CHECKED", "QUEUE", "Artifact", "after_write", "generate"]
__all__ += ["live_problem", "load_generated", "pending_relocks"]

EXIT_OK, EXIT_ERROR = 0, 1


@dataclass(frozen=True)
class Artifact:
    key: str  # artifact name (generated.json, backups)
    cli: str  # command-line name
    path_key: str  # config paths key
    file: str  # file name in --out-dir (the lock registry: also inside lock_dir)


ARTIFACTS = (
    Artifact("ssh_config", "ssh-config", "ssh_config", "ssh_config"),
    Artifact("ssh_sudo", "ssh-sudo", "ssh_sudo", "ssh-sudo"),
    Artifact("lock_registry", "lock-registry", "lock_dir", "registry.yaml"),
    Artifact("llm_registry", "llm-registry", "llm_registry", "servers.yaml"),
    Artifact("server_groups", "server-groups", "server_groups", "Server-Groups.md"),
)
CLI_NAMES = {a.cli: a for a in ARTIFACTS}
HASH_CHECKED = ("ssh_config", "ssh_sudo", "llm_registry")
GENERATED = "generated.json"
QUEUE = os.path.join("queue", "relock.jsonl")


class Refused(Exception):  # noqa: N818
    def __init__(self, message: str, hand_edit: bool = False) -> None:
        super().__init__(message)
        self.hand_edit = hand_edit


def _sha_file(path: str) -> str | None:
    try:
        with open(path, "rb") as fh:
            return hashlib.sha256(fh.read()).hexdigest()
    except FileNotFoundError:
        return None


def load_generated(state_dir: str) -> dict:
    """{artifact: sha256} of state_dir/generated.json ({} when absent); unreadable -> Refused."""
    try:
        with open(os.path.join(state_dir, GENERATED), encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError):
        raise Refused("state_dir/generated.json cannot be read") from None
    if not isinstance(data, dict):
        raise Refused("state_dir/generated.json must hold an object")
    return {k: v for k, v in data.items() if isinstance(k, str) and isinstance(v, str)}


def _save_generated(state_dir: str, data: dict) -> None:
    text = json.dumps(data, indent=1, sort_keys=True) + "\n"
    path = os.path.join(state_dir, GENERATED)
    atomic.write(path, text, state_dir=state_dir, artifact="generated", backup=False, new_mode=0o600)


ALL_PENDING = "*"  # no host name can be "*": every host counts as pending


def pending_relocks(state_dir: str | None) -> list[str]:
    if not state_dir:
        return []
    try:
        with open(os.path.join(state_dir, QUEUE), encoding="utf-8") as fh:
            lines = fh.read().splitlines()
    except FileNotFoundError:
        return []
    hosts = []
    for line in lines:
        try:
            entry = json.loads(line)
        except ValueError:
            continue
        if isinstance(entry, dict) and isinstance(entry.get("host"), str):
            hosts.append(entry["host"])
        elif isinstance(entry, dict) and entry.get("all") is True:  # B13:r1: a queued relock --all
            hosts.append(ALL_PENDING)
    return hosts


def _read(path: str) -> str:
    with open(path, encoding="utf-8", newline="") as fh:
        return fh.read()


def _template(art: Artifact, out_dir: str, paths: Mapping[str, str]) -> str:
    for path in (os.path.join(out_dir, art.file), paths.get(art.path_key)):
        if path and os.path.isfile(path):
            return _read(path)
    raise Refused(
        f"needs its current file as the template (none in the out dir, no configured {art.path_key})"
    )


def _lock_registry_out(ctx, snapshot: dict, out_dir: str) -> str:
    """B10:m2: only write_lock_registry writes a registry. The out dir starts from the enforced local file
    (copied once when the out dir has none), so the merge (rule 3) gives what --live would write."""
    target = os.path.join(out_dir, "registry.yaml")
    local = ctx.config.paths.get("lock_dir")
    copied = False
    if not os.path.lexists(target) and local and os.path.isfile(os.path.join(local, "registry.yaml")):
        base = _read(os.path.join(local, "registry.yaml"))
        copied = (
            atomic.write(target, base, state_dir=ctx.config.state_dir, artifact="lock_registry", backup=False)
            == "written"
        )
    status = write_lock_registry(
        out_dir, snapshot, pending_relocks(ctx.config.state_dir), state_dir=ctx.config.state_dir
    )
    return "written" if copied else status


def _render_out(art: Artifact, snapshot: dict, out_dir: str, paths: Mapping[str, str]) -> str:
    if art.key == "ssh_config":
        return render_ssh_config(snapshot)
    if art.key == "ssh_sudo":
        return render_ssh_sudo(_template(art, out_dir, paths), snapshot)
    if art.key == "llm_registry":
        return render_llm_registry(snapshot)
    return render_server_groups(snapshot, _template(art, out_dir, paths)).text


def target_path(art: Artifact, paths: Mapping[str, str]) -> str:
    base = paths[art.path_key]
    return os.path.join(base, art.file) if art.key == "lock_registry" else base


def _write_live(art: Artifact, snapshot: dict, ctx, overwrite: bool, removals, renames, pending) -> str:
    target, state_dir = ctx.config.paths[art.path_key], ctx.config.state_dir
    if art.key == "ssh_config":
        return write_ssh_config(target, snapshot, state_dir=state_dir, live=True)
    if art.key == "ssh_sudo":
        return write_ssh_sudo(target, snapshot, state_dir=state_dir, live=True)
    if art.key == "lock_registry":
        return write_lock_registry(
            target, snapshot, pending, removals, renames, state_dir=state_dir, live=True
        )
    if art.key == "llm_registry":
        return write_llm_registry(target, snapshot, state_dir=state_dir, live=True)
    try:
        status, _ = write_server_groups(target, snapshot, state_dir=state_dir, live=True, overwrite=overwrite)
    except LegacyTableDiffers as exc:  # P2-D5 R2: the remedy first; the flag is named last and as lossy
        raise Refused(
            f"{exc}: if the database lacks vault text (e.g. imported before P2-D5), re-import before the"
            " switch (runbook G12, `inventory import --initial --replace`), or edit the table to the database"
            " rows; --overwrite-hand-edits drops the vault text the database lacks (lossy)"
        ) from None
    except HandEditError:
        raise Refused(
            "a generated block was edited by hand (--overwrite-hand-edits replaces it)",
            True,
        ) from None
    return status


def live_problem(ctx, selected: Iterable[Artifact]) -> str | None:
    """Why --live cannot run (exit 3), or None. Checked before anything is written."""
    if not ctx.config.allow_live_write:
        return "--live needs allow_live_write = true in the config"
    if not ctx.config.state_dir:
        return "--live needs a state_dir in the config"
    missing = [a.path_key for a in selected if not ctx.config.paths.get(a.path_key)]
    if missing:
        return f"--live needs the config path(s): {', '.join(missing)}"
    return None


def _out_dir(ctx, snapshot: dict, selected: list[Artifact], out_dir: str, report) -> int:
    code = EXIT_OK
    for art in selected:
        try:
            if art.key == "lock_registry":
                status = _lock_registry_out(ctx, snapshot, out_dir)
            else:
                text = _render_out(art, snapshot, out_dir, ctx.config.paths)
                target = os.path.join(out_dir, art.file)
                status = atomic.write(
                    target, text, state_dir=ctx.config.state_dir, artifact=art.key, backup=False
                )
        except (Refused, RenderError, atomic.AtomicWriteError) as exc:
            code = EXIT_ERROR
            print(f"inventory: refused: {art.key} ({art.cli}) - {exc}", file=ctx.err)
            continue
        print(f"{art.key}: {status}", file=report)
    return code


def _hand_edit(art: Artifact, target: str, generated: dict) -> None:
    on_disk = _sha_file(target)
    if on_disk is None:
        return
    if art.key not in generated:
        raise Refused("no recorded hash (`generate --live --adopt` records the current file)", True)
    if on_disk != generated[art.key]:
        raise Refused("the file differs from the last generated content (--overwrite-hand-edits)", True)


def generate(  # noqa: PLR0913
    ctx,
    snapshot: dict,
    selected: Iterable[Artifact],
    *,
    out_dir: str | None = None,
    adopt: bool = False,
    overwrite: bool = False,
    removals: Iterable[str] = (),
    renames: Mapping[str, str] | None = None,
    report=None,
) -> int:
    report = report or ctx.out
    selected = list(selected)
    if out_dir is not None:
        return _out_dir(ctx, snapshot, selected, out_dir, report)
    paths, state_dir = ctx.config.paths, ctx.config.state_dir
    generated = load_generated(state_dir)
    if adopt:
        for art in selected:
            sha = _sha_file(target_path(art, paths))
            if sha is not None:
                generated[art.key] = sha
        _save_generated(state_dir, generated)
    pending = pending_relocks(state_dir)
    code = EXIT_OK
    for art in selected:
        target = target_path(art, paths)
        try:
            if art.key in HASH_CHECKED and not overwrite:
                _hand_edit(art, target, generated)
            status = _write_live(art, snapshot, ctx, overwrite, removals, renames, pending)
        except Refused as exc:
            code = EXIT_ERROR
            what = "hand-edit detected" if exc.hand_edit else "refused"
            print(f"inventory: {what}: {art.key} - {exc}", file=ctx.err)
            continue
        except (RenderError, atomic.AtomicWriteError) as exc:
            code = EXIT_ERROR
            print(f"inventory: refused: {art.key} - {exc}", file=ctx.err)
            continue
        sha = _sha_file(target)
        if sha is not None and generated.get(art.key) != sha:
            generated[art.key] = sha
            _save_generated(state_dir, generated)
        print(f"{art.key}: {status}", file=report)
    return code


def after_write(ctx, removals: Iterable[str] = (), renames: Mapping[str, str] | None = None) -> int:
    if not ctx.config.allow_live_write:
        print("inventory: not regenerated (allow_live_write=false)", file=ctx.err)
        return EXIT_OK
    problem = live_problem(ctx, ARTIFACTS)
    if problem:
        print(f"inventory: not regenerated ({problem})", file=ctx.err)
        return EXIT_ERROR
    try:
        snapshot = ctx.snapshot()
    except (api_client.Offline, api_client.ApiError) as exc:
        print(
            f"inventory: not regenerated (the snapshot could not be read: {type(exc).__name__})", file=ctx.err
        )
        return EXIT_ERROR
    try:
        return generate(ctx, snapshot, ARTIFACTS, removals=removals, renames=renames, report=ctx.err)
    except Refused as exc:
        print(f"inventory: not regenerated ({exc})", file=ctx.err)
        return EXIT_ERROR
