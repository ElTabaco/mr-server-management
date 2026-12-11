"""Snapshot builder (plan 1.3, 1.4; T23 part A). Stdlib only.

build(sources) turns the PARSED source files of the one-time initial import into an `msm-snapshot/2` document
plus a Report. Part A (this module so far): hosts, aliases, groups, interfaces, access, SSH options, artifact
entries and vault rows.

Precedence (plan 1.3; the first source that has a value wins, every differing value is a conflict):
    host.name            registry `name` -> SSH Host pattern -> vault Host cell
    primary interface ip registry `ip` -> SSH `HostName` (only if an IPv4) -> vault IP cell
    host.group           registry `group` -> SSH group block -> vault section
A host is identified across sources by its names first: a source entry whose names (first pattern,
aliases, other patterns) contain a known host name or alias belongs to that host; only an entry none of
whose names is known is matched by an IPv4 that exactly one host owns. An entry whose first pattern is not
the chosen name is a `name` conflict. Hosts found only in a later source are added in that source's order.
One source never merges two of its own entries (B6:b1): an entry whose names point to two hosts, or whose
own first name belongs to a host that already has an entry from the same source, raises BuildError; an
entry that only SHARES an alias or IP with another entry of its source stays a host of its own (its lock
state included) and is listed in Report.ambiguous, as is every token of an entry owned by another host.
Derived: aliases (registry), SSH options and `is_container_host` (HostName host.containers.internal) from
the SSH config, access (ssh :22 when the host has an SSH Host block; an Access cell whose first word is
`adb`, any case - the real form is 'ADB key ...' - adds adb :5555),
sudo secret NAME and password_login from ssh-sudo (each entry attached to exactly one host; an entry that
matches no host is listed in Report.orphan_sudo_entries, one that matches several hosts or a host that already
has an entry in Report.ambiguous; a host with an entry but no SSH Host block gets its ssh access row from the
entry), artifact entries (sort_order = position * 10: per group for
the SSH config and the vault table, file-wide for ssh-sudo and the registry), vault rows (cells except
Host/IP/User, whose values are derived; an IP/User cell `<value> <note>` keeps its verbatim note as the row's
cell of that column, P2-D5 - the value of an annotated IP cell is a vault IP like a plain one; an IP value
that is neither '-' nor an IPv4 address is a BuildError), role (the host's `Role/Status` or `Role` table
cell, sourced import:server_groups), doc links (one vault link `Projects/Server-Groups#<heading text>` per
host heading),
groups (description = first SSH group comment line; `hard_restriction` = a 'HARD: ' line; `usage_rule` = the
first other line after the description, taken as written - the real comments carry no marker that tells a
rule from a remark; vault heading/intro/columns; SSH blank-line layout).
No source format carries an entity type: every host gets the default `server`; the real type comes with
Phase-2 population (A2).

Part B1 (T24A): lock states from the registry (host_lock + lock_seq null; a host missing from a present
registry gets the registry default state - server-lock treats unknown hosts as LOCKED - and no registry gives
no lock facts), lock exceptions in file order with lanes from `msm_inventory.lanes` over the built hosts'
names/aliases/IPs, the registry texts (header, exceptions comment) and audit lines (seq, line, key_order,
natural_key, source "import"). An audit `host` that names no built host (name or alias) is kept as text and
listed in Report.orphan_audit_hosts (stored with host_id NULL).

Part B2 (T24B): LLM records of servers.yaml (parsers/llm_registry -> llm_record.split) attach to the host
their key, `server.host` or `server.ssh` names (the key may be an alias, so it is no name source; a record
naming no known host adds a host named by its key; `server.host` is the last IP source, plan 1.3): llm
{record_name, sort_order, revision 1, llm_server columns, checklist, layout}, hardware/os_info columns and
llm-history events, all sourced import:llm_registry. An LLM `runtime.endpoint` URL becomes the service
`<record_name>-llm-endpoint` (kind llm-endpoint; port and protocol from the URL; no status - servers.yaml
carries none). Artifact texts of every source (ssh_config header/defaults, ssh-sudo PASSWORD_LOGIN comment,
servers.yaml header). Not import facts, so not built: the entity-type catalogue (migration seed / owner) and
notes-sourced services (population, A2).

Every imported value carries {kind: "import", ref: "import:<artifact>", at: Sources.import_at}.
Partial source sets are allowed only with partial=True (diff); a full build needs every REQUIRED source.
"""

from __future__ import annotations

import copy
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from msm_inventory import lanes, snapshot, vault_notes
from msm_inventory.parsers.llm_registry import LlmRecord, LlmRegistry
from msm_inventory.parsers.lock_audit import AuditLine
from msm_inventory.parsers.lock_registry import Registry, exception_record, host_lock
from msm_inventory.parsers.server_groups import GroupSection, ServerGroups, doc_links
from msm_inventory.parsers.ssh_config import SshConfig, SshHost
from msm_inventory.parsers.ssh_sudo import SshSudo

__all__ = ["REQUIRED", "BuildError", "Conflict", "Report", "Sources", "build", "vault_cells"]

REQUIRED = ("lock_registry", "lock_audit", "ssh_config", "ssh_sudo", "llm_registry", "server_groups")
DEFAULT_ENTITY_TYPE = "server"
CONTAINER_HOSTNAME = "host.containers.internal"
# values are derived, never stored; IP/User keep their note (P2-D5); RAM/Disk come from hardware.memory_mb and
# the disks (P2-D8, A3)
DERIVED_VAULT_COLUMNS = ("Host", "IP", "User", "RAM", "Disk")
ROLE_COLUMNS = ("Role/Status", "Role")
VAULT_NOTE = "Projects/Server-Groups"
HARD_PREFIX = "HARD: "
ADB_PORT = 5555
# the Access cell's first word is `adb` (any case): the real form is 'ADB key `<path>`, port 5555; ...'
_ADB_ACCESS = re.compile(r"adb(?:$|[\s,;])", re.IGNORECASE)
SSH_PORT = 22
LLM_SERVICE_KIND = "llm-endpoint"
LLM_SERVICE_SUFFIX = "-llm-endpoint"


def vault_cells(row_cells: dict) -> dict:
    """The cells a vault row stores: every column but the derived ones, plus the verbatim IP/User notes
    (P2-D5)."""
    cells = {k: v for k, v in row_cells.items() if k not in DERIVED_VAULT_COLUMNS}
    for col in vault_notes.NOTE_COLUMNS:  # P2-D5: the verbatim note after the derived value
        _value, note = vault_notes.split_cell(row_cells.get(col))
        if note is not None:
            cells[col] = note
    return cells


class BuildError(ValueError):
    """The sources cannot be built into a snapshot (message names the rule, never a value)."""


@dataclass
class Sources:
    lock_registry: Registry | None = None
    lock_audit: list[AuditLine] | None = None
    ssh_config: SshConfig | None = None
    ssh_sudo: SshSudo | None = None
    llm_registry: LlmRegistry | None = None
    server_groups: ServerGroups | None = None
    import_at: str = "1970-01-01T00:00:00Z"


@dataclass
class Conflict:
    field: str  # e.g. "hosts.<name>.ip"
    sources: dict  # source artifact -> value, in precedence order
    chosen: object


@dataclass
class Report:
    conflicts: list[Conflict] = field(default_factory=list)
    orphan_audit_hosts: list[str] = field(default_factory=list)
    # {artifact, entry, shares, with}: an entry of ARTIFACT (named ENTRY) shares the name/alias/IP SHARES with
    # the host WITH; it is kept apart (B6:b1) or, for ssh-sudo, not attached (B6:b3)
    ambiguous: list[dict] = field(default_factory=list)
    orphan_sudo_entries: list[str] = field(default_factory=list)  # first pattern of an entry matching no host


@dataclass
class _Host:
    name: str
    order: tuple[int, int]
    names: dict = field(default_factory=dict)  # artifact -> name used there
    ips: dict = field(default_factory=dict)
    groups: dict = field(default_factory=dict)
    aliases: list[str] = field(default_factory=list)
    ssh: SshHost | None = None
    ssh_group: str | None = None
    ssh_order: int = 0
    row: tuple | None = None  # (GroupSection, Row, index)
    reg_order: int | None = None
    reg: dict | None = None
    llm: LlmRecord | None = None
    llm_order: int = 0
    sudo: tuple | None = None  # (SudoEntry, index)


def _is_ipv4(value: object) -> bool:
    try:
        ipaddress.IPv4Address(value)  # type: ignore[arg-type]
    except (ValueError, TypeError):
        return False
    return True


class _Builder:
    def __init__(self, sources: Sources) -> None:
        self.src = sources
        self.report = Report()
        self.hosts: list[_Host] = []
        self.by_token: dict[str, _Host] = {}
        self.shared: set[str] = set()  # tokens that more than one entry names (never used to resolve an IP)
        sg = sources.server_groups
        self.links = doc_links(sg, VAULT_NOTE) if sg is not None else {}

    def source(self, artifact: str) -> dict:
        return {"kind": "import", "ref": f"import:{artifact}", "at": self.src.import_at}

    # ------------------------------------------------------------------ identity

    def _ambiguous(self, artifact: str, entry: str, token: str, other: _Host) -> None:
        item = {"artifact": artifact, "entry": entry, "shares": token, "with": other.name}
        if item not in self.report.ambiguous:
            self.report.ambiguous.append(item)

    def _resolve(self, artifact: str, first: str, tokens: list[str]) -> tuple[_Host | None, list[str]]:
        """(host the entry belongs to or None, tokens it shares with an existing host it is kept apart from).
        Names first; an IPv4 only when no name is known, exactly one host owns it and it is not shared."""
        names = [t for t in [first, *tokens] if not _is_ipv4(t)]
        ips = [t for t in [first, *tokens] if _is_ipv4(t)]
        hits: list[_Host] = []
        for t in names:
            h = self.by_token.get(t)
            if h is not None and h not in hits:
                hits.append(h)
        if len(hits) > 1:
            raise BuildError(f"one {artifact} entry names two hosts")
        if hits:
            host = hits[0]
            if artifact not in host.names:
                return host, []
            if self.by_token.get(first) is host:
                raise BuildError(f"two {artifact} entries name one host")
            return None, [t for t in names if self.by_token.get(t) is host]
        owners = {id(self.by_token[t]): self.by_token[t] for t in ips if t in self.by_token}
        if len(owners) == 1 and not any(t in self.shared for t in ips):
            host = next(iter(owners.values()))
            if artifact not in host.names:
                return host, []
        return None, [t for t in ips if t in self.by_token]

    def _register(self, host: _Host, artifact: str, entry: str, tokens: list[str]) -> None:
        for t in tokens:
            owner = self.by_token.setdefault(t, host)
            if owner is not host:
                self.shared.add(t)
                self._ambiguous(artifact, entry, t, owner)

    def _attach(self, artifact: str, first: str, tokens: list[str], order: tuple[int, int]) -> _Host:
        host, shared = self._resolve(artifact, first, tokens)
        if host is None:
            for t in shared:
                self.shared.add(t)
                self._ambiguous(artifact, first, t, self.by_token[t])
            host = _Host(name=first, order=order)
            self.hosts.append(host)
            self._register(host, artifact, first, [first])
        self._register(host, artifact, first, tokens)
        host.names[artifact] = first
        return host

    def collect(self) -> None:
        reg, ssh, sg = self.src.lock_registry, self.src.ssh_config, self.src.server_groups
        if reg is not None:
            for i, h in enumerate(reg.hosts):
                aliases = list(h.get("aliases") or [])
                ip = h.get("ip")
                host = self._attach("lock_registry", h["name"], [*aliases, *([ip] if ip else [])], (0, i))
                host.aliases = aliases
                host.ips["lock_registry"] = ip
                host.groups["lock_registry"] = h.get("group")
                host.reg_order = i
                host.reg = h
        if ssh is not None:
            n = 0
            for g in ssh.groups:
                for j, sh in enumerate(g.hosts):
                    hostname = next((v for k, v in sh.options if k.lower() == "hostname"), None)
                    host = self._attach("ssh_config", sh.names[0], sh.names[1:], (1, n))
                    host.ssh, host.ssh_group, host.ssh_order = sh, g.name, (j + 1) * 10
                    if _is_ipv4(hostname):
                        host.ips["ssh_config"] = hostname
                    host.groups["ssh_config"] = g.name
                    n += 1
        if sg is not None:
            n = 0
            for section in sg.groups:
                group = section.heading[3:].strip()
                for j, row in enumerate(section.rows):
                    ip, _note = vault_notes.split_cell(row.cells.get("IP"))
                    if ip is not None and not _is_ipv4(ip):
                        raise BuildError(
                            "a vault IP cell must be '-' or an IPv4 address, optionally followed by a note"
                        )
                    host = self._attach("server_groups", row.host, [ip] if ip else [], (2, n))
                    host.row = (section, row, j)
                    if ip is not None:
                        host.ips["server_groups"] = ip
                    host.groups["server_groups"] = group
                    n += 1
        if self.src.llm_registry is not None:
            for i, rec in enumerate(self.src.llm_registry.records):
                self._attach_llm(rec, i)
        if self.src.ssh_sudo is not None:
            self._attach_sudo()

    def _attach_sudo(self) -> None:
        """Each ssh-sudo entry belongs to exactly one host (B6:b3): the host whose name is one of the entry's
        names, or whose name/alias is the entry's first name."""
        for i, entry in enumerate(self.src.ssh_sudo.entries):
            first = entry.names[0]
            cands = [h for h in self.hosts if h.name in entry.names or first in (h.name, *h.aliases)]
            if not cands:
                if first not in self.report.orphan_sudo_entries:
                    self.report.orphan_sudo_entries.append(first)
            elif len(cands) > 1:
                for h in cands:
                    self._ambiguous("ssh_sudo", first, first, h)
            elif cands[0].sudo is not None:
                host = cands[0]
                self._ambiguous(
                    "ssh_sudo", first, first if first in (host.name, *host.aliases) else host.name, host
                )
            else:
                cands[0].sudo = (entry, i)

    def _attach_llm(self, rec: LlmRecord, i: int) -> None:
        server = rec.record.get("server")
        server = server if isinstance(server, dict) else {}
        # B14:g2: the owner's server-registry layout is server.{name, hostname, address};
        # server.{host, ssh} is accepted too
        address = next((server.get(k) for k in ("address", "host") if _is_ipv4(server.get(k))), None)
        ip = address
        names = [server.get(k) for k in ("ssh", "hostname", "name")]
        tokens = list(dict.fromkeys(t for t in (*names, ip) if isinstance(t, str) and t))
        host, shared = self._resolve("llm_registry", rec.record_name, tokens)
        if host is None:
            for t in shared:
                self.shared.add(t)
                self._ambiguous("llm_registry", rec.record_name, t, self.by_token[t])
            host = _Host(name=rec.record_name, order=(3, i))
            self.hosts.append(host)
            self._register(host, "llm_registry", rec.record_name, [rec.record_name, *tokens])
        if host.llm is not None:
            raise BuildError("two LLM records belong to one host")
        host.llm, host.llm_order = rec, i
        if ip is not None:
            host.ips["llm_registry"] = ip

    def choose(
        self, host: _Host, what: str, values: dict, carried: object = None
    ) -> tuple[object, str | None]:
        """First present value in precedence order; a differing value is a Conflict whose `chosen` is the
        value the snapshot carries (CARRIED when the caller fixes it, e.g. the host name)."""
        present = {k: v for k, v in values.items() if v is not None}
        if not present:
            return None, None
        artifact, chosen = next(iter(present.items()))
        if carried is not None:
            chosen = carried
        if len(set(map(str, present.values()))) > 1:
            self.report.conflicts.append(Conflict(f"hosts.{host.name}.{what}", present, chosen))
        return chosen, artifact

    # ------------------------------------------------------------------ parts

    def host(self, h: _Host) -> dict:
        self.choose(h, "name", h.names, carried=h.name)
        ip, ip_from = self.choose(h, "ip", h.ips)
        group, _ = self.choose(h, "group", h.groups)
        out: dict = {
            "name": h.name,
            "entity_type": DEFAULT_ENTITY_TYPE,
            "group": group,
            "aliases": list(h.aliases),
            "interfaces": [],
            "access": [],
            "ssh_options": [],
            "artifacts": {},
            "vault_row": None,
            "lock": self._lock(h),
            "role": None,
            "doc_links": [dict(link) for link in self.links.get(h.name, [])],
            "is_container_host": False,
            "attributes": {},
            "sources": {},
        }
        if ip is not None:
            out["interfaces"].append(
                {
                    "ifname": None,
                    "ip": ip,
                    "mac": None,
                    "kind": None,
                    "is_primary": True,
                    "ord": 0,
                    "attributes": {},
                    "sources": {"ip": self.source(ip_from)},
                }
            )
        self._ssh(h, out)
        self._sudo(h, out)
        if h.reg_order is not None:
            out["artifacts"]["lock_registry"] = {
                "sort_order": (h.reg_order + 1) * 10,
                "names": [],
                "comment_before": [],
            }
        self._vault(h, out)
        self._llm(h, out)
        return out

    def _llm(self, h: _Host, out: dict) -> None:
        out["llm"], out["hardware"], out["os"], out["events"] = None, None, None, []
        if h.llm is None:
            return
        parts = copy.deepcopy(h.llm.parts)
        out["llm"] = {
            "record_name": h.llm.record_name,
            "sort_order": (h.llm_order + 1) * 10,
            "revision": 1,
            **parts["columns"]["llm_server"],
            "checklist": parts["checklist"],
            "layout": parts["layout"],
        }
        for table, key in (("hardware", "hardware"), ("os_info", "os")):
            cols = parts["columns"][table]
            if cols:
                sources = {c: self.source("llm_registry") for c in cols}
                out[key] = {**cols, "attributes": {}, "sources": sources}
        out["events"] = [{**e, "source": "import:llm_registry"} for e in parts["events"]]

    def service(self, host: dict) -> dict | None:
        llm = host.get("llm")
        url = llm.get("endpoint") if llm else None
        if not isinstance(url, str):
            return None
        try:
            parts = urlsplit(url)
            port = parts.port
        except ValueError:
            parts, port = None, None
        svc = {
            "name": llm["record_name"] + LLM_SERVICE_SUFFIX,
            "kind": LLM_SERVICE_KIND,
            "host": host["name"],
            "namespace": None,
            "argo_app": None,
            "lb_ip": None,
            "port": port,
            "protocol": (parts.scheme or None) if parts else None,
            "endpoint_url": url,
            "status": None,
            "attributes": {},
        }
        facts = ("port", "protocol", "endpoint_url")
        svc["sources"] = {k: self.source("llm_registry") for k in facts if svc[k] is not None}
        return svc

    def _lock(self, h: _Host) -> dict | None:
        reg = self.src.lock_registry
        if reg is None:
            return None
        if h.reg is not None:
            return {**host_lock(h.reg), "lock_seq": None}
        return {
            "state": reg.default_state,
            "unlocked_for": None,
            "unlocked_by_text": None,
            "unlocked_at": None,
            "extra": {},
            "extra_order": [],
            "lock_seq": None,
        }

    def _ssh(self, h: _Host, out: dict) -> None:
        if h.ssh is None:
            return
        out["ssh_options"] = [list(o) for o in h.ssh.options]
        out["artifacts"]["ssh_config"] = {
            "sort_order": h.ssh_order,
            "names": list(h.ssh.names),
            "comment_before": list(h.ssh.comment_before),
        }
        out["access"].append(
            {
                "protocol": "ssh",
                "port": SSH_PORT,
                "credential_ref": None,
                "sudo_secret_ref": None,
                "password_login": False,
            }
        )
        if any(k.lower() == "hostname" and v == CONTAINER_HOSTNAME for k, v in h.ssh.options):
            out["is_container_host"] = True
            out["sources"]["is_container_host"] = self.source("ssh_config")

    def _sudo(self, h: _Host, out: dict) -> None:
        sudo = self.src.ssh_sudo
        if sudo is None or h.sudo is None:
            return
        entry, i = h.sudo
        out["artifacts"]["ssh_sudo"] = {
            "sort_order": (i + 1) * 10,
            "names": list(entry.names),
            "comment_before": list(entry.comment_before),
        }
        ssh = next((a for a in out["access"] if a["protocol"] == "ssh"), None)
        if ssh is None:  # no SSH Host block: the entry itself says the host is reached over ssh
            ssh = {
                "protocol": "ssh",
                "port": SSH_PORT,
                "credential_ref": None,
                "sudo_secret_ref": None,
                "password_login": False,
            }
            out["access"].append(ssh)
        ssh["sudo_secret_ref"] = entry.secret_name
        ssh["password_login"] = entry.secret_name in sudo.password_login

    def _vault(self, h: _Host, out: dict) -> None:
        if h.row is None:
            return
        _section, row, index = h.row
        cells = vault_cells(row.cells)
        out["vault_row"] = {"cells": cells, "sort_order": (index + 1) * 10}
        role = next((cells[c] for c in ROLE_COLUMNS if c in cells), None)
        if role:
            out["role"] = role
            out["sources"]["role"] = self.source("server_groups")
        out["artifacts"]["server_groups"] = {
            "sort_order": (index + 1) * 10,
            "names": [],
            "comment_before": [],
        }
        # B7:b3r - the adb row follows the vault Access cell alone (an ssh-sudo row may already be there)
        adb = _ADB_ACCESS.match(cells.get("Access", "").strip()) is not None
        if adb and not any(a["protocol"] == "adb" for a in out["access"]):
            out["access"].append(
                {
                    "protocol": "adb",
                    "port": ADB_PORT,
                    "credential_ref": None,
                    "sudo_secret_ref": None,
                    "password_login": False,
                }
            )

    def groups(self) -> list[dict]:
        ssh, sg = self.src.ssh_config, self.src.server_groups
        sections: dict[str, GroupSection] = {}
        for section in sg.groups if sg is not None else []:
            sections.setdefault(section.heading[3:].strip(), section)
        ordered = [g.name for g in ssh.groups] if ssh is not None else []
        ordered += list(sections)
        ordered += [h.groups.get("lock_registry") for h in self.hosts]
        names = [n for n in dict.fromkeys(ordered) if n is not None]  # B6:b2: each group once, first position
        ssh_groups = {g.name: g for g in ssh.groups} if ssh is not None else {}
        out = []
        for i, name in enumerate(names):
            g = ssh_groups.get(name)
            texts = [line[1:].strip() for line in (g.comment if g else [])]
            group: dict = {
                "name": name,
                "sort_order": (i + 1) * 10,
                "description": texts[0] if texts else None,
                "usage_rule": None,
                "hard_restriction": None,
                "ssh_comment": list(g.comment) if g else [],
                "ssh_blank_after_comment": g.blank_after_comment if g else True,
                "vault": None,
                "attributes": {},
            }
            hard = [t[len(HARD_PREFIX) :] for t in texts[1:] if t.startswith(HARD_PREFIX)]
            rules = [t for t in texts[1:] if not t.startswith(HARD_PREFIX)]
            group["hard_restriction"] = hard[0] if hard else None
            group["usage_rule"] = rules[0] if rules else None
            section = sections.get(name)
            if section is not None:
                group["vault"] = {
                    "heading": section.heading,
                    "intro": list(section.intro),
                    "columns": list(section.columns),
                }
            out.append(group)
        return out


def _tokens(host: dict) -> list[str]:
    return [host["name"], *host["aliases"], *(nic["ip"] for nic in host["interfaces"] if nic["ip"])]


def _lock_exceptions(reg: Registry | None, hosts: list[dict]) -> list[dict]:
    if reg is None:
        return []
    tokens = {h["name"]: _tokens(h) for h in hosts}
    out = []
    for i, exc in enumerate(reg.exceptions):
        rec = exception_record(exc)
        out.append({**rec, "lanes": lanes.lanes(rec["fields"], tokens), "sort_order": (i + 1) * 10})
    return out


def _lock_audit(lines: list[AuditLine] | None, hosts: list[dict], report: Report) -> list[dict]:
    known = {t for h in hosts for t in (h["name"], *h["aliases"])}
    out = []
    for i, a in enumerate(lines or []):
        orphan = a.host_text is not None and a.host_text not in known
        if orphan and a.host_text not in report.orphan_audit_hosts:
            report.orphan_audit_hosts.append(a.host_text)
        out.append(
            {
                "seq": i + 1,
                "line": dict(a.line),
                "key_order": list(a.key_order),
                "source": "import",
                "natural_key": a.natural_key,
            }
        )
    return out


def _artifact_texts(src: Sources) -> list[dict]:
    slots: list[tuple[str, str, list[str]]] = []
    if src.lock_registry is not None:
        slots += [
            ("lock_registry", "header", src.lock_registry.header),
            ("lock_registry", "exceptions_comment", src.lock_registry.exceptions_comment),
        ]
    if src.ssh_config is not None:
        slots += [
            ("ssh_config", "header", src.ssh_config.header),
            ("ssh_config", "defaults", src.ssh_config.defaults),
        ]
    if src.ssh_sudo is not None:
        slots.append(("ssh_sudo", "password_login_comment", src.ssh_sudo.password_login_comment))
    if src.llm_registry is not None:
        slots.append(("llm_registry", "header", src.llm_registry.header))
    return [{"artifact": a, "slot": slot, "body": "\n".join(lines)} for a, slot, lines in slots if lines]


def build(sources: Sources, *, partial: bool = False) -> tuple[dict, Report]:
    """(normalized msm-snapshot/2 document, Report) of SOURCES; partial=True only for diff."""
    if not partial:
        missing = [name for name in REQUIRED if getattr(sources, name) is None]
        if missing:
            raise BuildError(f"missing source(s) for a full build: {', '.join(missing)}")
    b = _Builder(sources)
    b.collect()
    hosts = [b.host(h) for h in b.hosts]
    reg = sources.lock_registry
    doc = {
        "format": snapshot.FORMAT,
        "settings": {"lock.default_state": "LOCKED"},
        "artifact_texts": _artifact_texts(sources),
        "entity_types": [],
        "groups": b.groups(),
        "hosts": hosts,
        "services": [svc for svc in map(b.service, hosts) if svc is not None],
        "lock_exceptions": _lock_exceptions(reg, hosts),
        "lock_audit": _lock_audit(sources.lock_audit, hosts, b.report),
    }
    if reg is not None:
        doc["settings"] = {"lock.version": reg.version, "lock.default_state": reg.default_state}
    return snapshot.normalize(doc), b.report
