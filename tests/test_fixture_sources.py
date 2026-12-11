"""T58B: source-format fixtures transcribed from dataset.json (plan 1.15, 0). Stdlib text checks only."""

import hashlib
import json
import re
from pathlib import Path

import pytest

FIX = Path(__file__).resolve().parent / "fixtures" / "synthetic"
DATASET = json.loads((FIX / "dataset.json").read_text(encoding="utf-8"))
FILES = (
    "registry.yaml",
    "audit.log",
    "ssh_config",
    "ssh-sudo",
    "servers.yaml",
    "Server-Groups.md",
    "Server-Groups.generated.md",
    "survey.jsonl",
)
HOSTS = {h["name"]: h for h in DATASET["hosts"]}
GUARD_MATCH = 'Match exec "/opt/data/bin/server-lock check %n -q >/dev/null 2>&1; [ \\"$?\\" = 3 ]"'
BLOCK_RE = re.compile(
    r"<!-- msm:begin group=(?P<g>[a-z0-9._-]+) sha256=(?P<h>[0-9a-f]{64}) -->\n(?P<body>.*?)"
    r"<!-- msm:end group=(?P=g) -->\n",
    re.S,
)


def text(name: str) -> str:
    return (FIX / name).read_text(encoding="utf-8")


def files_with(token: str) -> set:
    rx = re.compile(rf"(?<![A-Za-z0-9_-]){re.escape(token)}(?![A-Za-z0-9_-])")
    return {f for f in FILES if rx.search(text(f))}


MD = {"Server-Groups.md", "Server-Groups.generated.md"}


def _expected_name_files(h: dict) -> set:
    out = {"registry.yaml"} | MD
    if "ssh_config" in h["artifacts"]:
        out.add("ssh_config")
    if "ssh_sudo" in h["artifacts"]:
        out.add("ssh-sudo")
    if any(line.get("host") == h["name"] for line in DATASET["audit"]):
        out.add("audit.log")
    if h["llm"] and h["llm"]["record_name"] == h["name"]:
        out.add("servers.yaml")
    if DATASET["survey"]["host"] == h["name"]:
        out.add("survey.jsonl")
    return out


@pytest.mark.parametrize("name", sorted(HOSTS))
def test_each_host_name_appears_in_exactly_the_expected_files(name):
    assert files_with(name) == _expected_name_files(HOSTS[name])


EXPECTED_TOKENS = {
    # aliases
    "mr-alpha": {"registry.yaml", "ssh_config", "ssh-sudo", "audit.log"},
    "mr-beta": {"registry.yaml", "ssh_config", "ssh-sudo", "servers.yaml"},
    "mr-delta": {"registry.yaml", "ssh_config", "ssh-sudo"},
    "delta-server": {"registry.yaml", "ssh_config", "ssh-sudo", "servers.yaml"},
    "mr-epsilon": {"registry.yaml", "ssh_config", "ssh-sudo"},
    "mr-eta": {"registry.yaml", "ssh_config", "ssh-sudo"},
    # IPs
    "192.0.2.10": {"registry.yaml", "ssh_config", "ssh-sudo", "audit.log"} | MD,
    "192.0.2.20": {"registry.yaml", "ssh_config", "servers.yaml", "audit.log"} | MD,
    "192.0.2.21": {"registry.yaml", "ssh_config", "servers.yaml"} | MD,
    "192.0.2.30": {"registry.yaml", "ssh_config", "survey.jsonl"} | MD,
    "192.0.2.40": {"registry.yaml", "ssh_config"} | MD,
    "192.0.2.41": {"registry.yaml", "audit.log"} | MD,
    "192.0.2.50": {"registry.yaml", "ssh_config", "ssh-sudo"} | MD,
    # secret NAMES (never values)
    "MR_ALPHA_SUDO_PASSWORD": {"ssh-sudo"},
    "MR_BETA_SUDO_PASSWORD": {"ssh-sudo"},
    "MR_DELTA_SSH_PASSWORD": {"ssh-sudo"},
    "MR_EPSILON_SUDO_PASSWORD": {"ssh-sudo"},
    "MR_ETA_SUDO_PASSWORD": {"ssh-sudo"},
    # orphan audit host
    "mr-omega-device": {"audit.log"},
}


@pytest.mark.parametrize("token", sorted(EXPECTED_TOKENS))
def test_aliases_ips_and_secret_names_appear_in_exactly_the_expected_files(token):
    assert files_with(token) == EXPECTED_TOKENS[token]


def test_every_dataset_alias_ip_and_secret_name_is_covered():
    aliases = {a for h in DATASET["hosts"] for a in h["aliases"]}
    ips = {h["ip"] for h in DATASET["hosts"]}
    secrets = {a["sudo_secret_ref"] for h in DATASET["hosts"] for a in h["access"] if a["sudo_secret_ref"]}
    assert aliases | ips | secrets <= set(EXPECTED_TOKENS)


def test_adb_host_is_absent_from_ssh_config_and_ssh_sudo():
    assert "ssh_config" not in files_with("mr-zeta-device")
    assert "ssh-sudo" not in files_with("mr-zeta-device")


# ---------------------------------------------------------------- per file


def test_registry_yaml_dump_format():
    lines = text("registry.yaml").split("\n")
    header = DATASET["texts"]["lock_registry.header"]  # B16-D1 (c): ends with the blank line of dump()
    assert header[-1] == "" and lines[: len(header)] == header
    lines = lines[len(header) - 4 :]  # the rest as if the header had 4 lines
    assert lines[4:8] == ["version: 1", 'default_state: "LOCKED"', "", "hosts:"]
    assert text("registry.yaml").endswith("\n") and not text("registry.yaml").endswith("\n\n")
    assert sum(1 for line in lines if line.startswith("  - name: ")) == 7
    assert sum(1 for line in lines if line.startswith("  - id: ")) == 3
    assert "exceptions:" in lines
    assert lines[lines.index("exceptions:") - 1] == DATASET["texts"]["lock_registry.exceptions_comment"][0]
    assert " #" not in "\n".join(lines[4:]).replace("\n#", "\n")  # loader strips ' #...'
    first = lines.index("hosts:") + 1
    keys = [line.split(":", 1)[0].strip(" -") for line in lines[first : first + 9]]
    assert keys == [
        "name",
        "aliases",
        "ip",
        "group",
        "state",
        "unlocked_for",
        "unlocked_by_text",
        "unlocked_at",
        "note",
    ]
    for line in lines[first:]:
        if line.startswith("    ") or line.startswith("  - "):
            json.loads(line.split(": ", 1)[1])  # every value is a JSON scalar/list
    assert '"Freigabe für Wartung – ok ✓"' in text("registry.yaml")


def test_audit_log_is_the_dataset_lines_in_order_and_key_order():
    rows = text("audit.log").splitlines()
    assert len(rows) == 10  # 9 of plan 1.15 + the B16-D1 line with a line feed in its authorization text
    assert [json.loads(r) for r in rows] == DATASET["audit"]
    assert [list(json.loads(r)) for r in rows] == [list(a) for a in DATASET["audit"]]
    assert rows == [json.dumps(a, ensure_ascii=False) for a in DATASET["audit"]]


def test_ssh_config_structure():
    lines = text("ssh_config").split("\n")
    assert lines[:2] == DATASET["texts"]["ssh_config.header"]
    assert lines.count(GUARD_MATCH) == 1
    assert lines[lines.index(GUARD_MATCH) + 1] == "    ProxyCommand /bin/false"
    defaults = DATASET["texts"]["ssh_config.defaults"]
    start = lines.index("Host *")
    assert lines[start : start + len(defaults)] == defaults
    groups = [
        line[len("# ===== GROUP: ") : -len(" =====")] for line in lines if line.startswith("# ===== GROUP: ")
    ]
    assert groups == ["cluster", "compute", "media", "lab", "spare"]
    host_lines = [line for line in lines if line.startswith("Host ") and line != "Host *"]
    assert len(host_lines) == 6
    for h in DATASET["hosts"]:
        if "ssh_config" not in h["artifacts"]:
            continue
        art = h["artifacts"]["ssh_config"]
        i = lines.index("Host " + " ".join(art["names"]))
        assert lines[i - len(art["comment_before"]) : i] == art["comment_before"]
        opts = []
        for line in lines[i + 1 :]:
            if not line.startswith("    "):
                break
            opts.append(line.strip().split(" ", 1))
        assert opts == h["ssh_options"]
    assert "ProxyCommand" not in "\n".join(lines[lines.index(GUARD_MATCH) + 2 :])
    assert "\n\n\n" not in text("ssh_config")


def test_ssh_sudo_region():
    src = text("ssh-sudo")
    region = src[src.index("HOSTS = {") : src.index("\n", src.index("PASSWORD_LOGIN = {")) + 1]
    entries = re.findall(r'^    "([A-Z0-9_]+)": \(([^)]*)\),$', region, re.M)
    assert [e[0] for e in entries] == [
        "MR_ALPHA_SUDO_PASSWORD",
        "MR_BETA_SUDO_PASSWORD",
        "MR_DELTA_SSH_PASSWORD",
        "MR_EPSILON_SUDO_PASSWORD",
        "MR_ETA_SUDO_PASSWORD",
    ]
    for key, tup in entries:
        names = [n.strip().strip('"') for n in tup.split(",") if n.strip()]
        host = next(h for h in DATASET["hosts"] if any(a["sudo_secret_ref"] == key for a in h["access"]))
        assert names == host["artifacts"]["ssh_sudo"]["names"] and len(names) in (2, 3)
    comments = re.findall(r"^    (# .*)$", region, re.M)
    assert len(comments) == 4
    assert re.search(r'^PASSWORD_LOGIN = \{"MR_DELTA_SSH_PASSWORD"\}$', region, re.M)
    assert DATASET["texts"]["ssh_sudo.password_login_comment"][0] + "\nPASSWORD_LOGIN = {" in region
    assert "next(k for k, names in HOSTS.items() if host in names)" in src


def test_servers_yaml_style():
    src = text("servers.yaml")
    lines = src.split("\n")
    header = DATASET["texts"]["llm_registry.header"]
    assert lines[: len(header)] == header and header[-1] == ""  # B10-D2: blank line after the header
    assert "\n  mr-beta-server:\n" in src and "\n  delta-server:\n" in src
    assert "      last_verified_at: 2026-01-15\n" in src  # unquoted date scalar
    assert "      failures: none\n" in src and "      failures: []\n" in src
    assert src.count("    - at: ") == 3
    # server-registry.py's own dump (width 100: PyYAML folds long quoted text at the first space past the
    # width, so a folded line may be longer, and a continuation line may start with '#', B11-D1)
    import yaml

    dumped = yaml.safe_dump(yaml.safe_load(src), sort_keys=False, default_flow_style=False, width=100)
    assert src == "\n".join(header) + "\n" + dumped
    assert any(line.lstrip().startswith("#") for line in lines[len(header) :])
    assert "{" not in src  # block style only (default_flow_style=False) except the empty list


def _strip_tables(md: str) -> str:
    return "\n".join(line for line in md.split("\n") if not line.startswith("|"))


def test_generated_md_prose_identical_and_one_valid_block_per_group():
    legacy, generated = text("Server-Groups.md"), text("Server-Groups.generated.md")
    blocks = list(BLOCK_RE.finditer(generated))
    assert [b["g"] for b in blocks] == ["cluster", "compute", "media", "lab", "spare"]
    for b in blocks:
        assert hashlib.sha256(b["body"].encode("utf-8")).hexdigest() == b["h"]
    outside = BLOCK_RE.sub("", generated)
    assert _strip_tables(outside) == _strip_tables(legacy)
    assert "## Notes" in legacy and legacy.startswith(DATASET["vault"]["title"] + "\n")
    tables = re.findall(r"((?:^\|.*\n)+)", legacy, re.M)
    assert [b["body"] for b in blocks] == tables


def test_vault_tables_rows_and_prose():
    legacy = text("Server-Groups.md")
    rows = [line for line in legacy.split("\n") if line.startswith("| mr-")]
    assert len(rows) == 7
    assert sum(1 for line in legacy.split("\n") if line.startswith("| Host |")) == 5
    for h in DATASET["hosts"]:
        cells = h["vault_row"]["cells"]
        ip = h["ip"] + (" " + cells["IP"] if "IP" in cells else "")  # P2-D5: a note follows the value
        assert f"| {h['name']} | {ip} |" in legacy
        assert "\n".join(h["vault_prose"]) in legacy
    assert "- **CPU:** example-cpu-1" in legacy


VAULT_NOTE = "Projects/Server-Groups"


def test_every_import_fact_of_the_dataset_is_carried_by_a_source_file():
    """FFIX for the T23 golden gap: the dataset holds no import fact that the real formats cannot carry.

    role = the host's Role/Status table cell; one vault doc link per `### <host>` heading; group description =
    first SSH group comment line, hard_restriction = a `HARD: ` line, usage_rule = the first other line after
    the description (a placeholder such as `no hosts yet` included: the real comments have no marker that
    tells a rule from a remark, so the import takes the line and the owner edits it later).
    """
    legacy = text("Server-Groups.md").split("\n")
    ssh = text("ssh_config")
    for h in DATASET["hosts"]:
        assert h["role"] == h["vault_row"]["cells"]["Role/Status"], h["name"]
        headings = [line[4:] for line in legacy if line == f"### {h['name']}"]
        assert h["doc_links"] == [
            {"kind": "vault", "target": f"{VAULT_NOTE}#{t}", "title": t} for t in headings
        ], h["name"]
    for g in DATASET["groups"]:
        assert "\n".join(g["ssh_comment"]) in ssh
        texts = [line[2:] for line in g["ssh_comment"]]
        hard = [t[len("HARD: ") :] for t in texts[1:] if t.startswith("HARD: ")]
        rules = [t for t in texts[1:] if not t.startswith("HARD: ")]
        assert g["description"] == texts[0]
        assert g["hard_restriction"] == (hard[0] if hard else None), g["name"]
        assert g["usage_rule"] == (rules[0] if rules else None), g["name"]


def test_survey_jsonl():
    rows = [json.loads(r) for r in text("survey.jsonl").splitlines()]
    assert rows and all(r["format"] == "msm-survey/3" and r["host"] == "mr-gamma-nas" for r in rows)
    # B16:s1: the shape of a real survey/host-survey.sh run (script order, its keys, ip as ADDRESS/PREFIX,
    # loopback and virtual interfaces included, storage = mount/fs/size_mb, exports as separate lines)
    kinds = [r["kind"] for r in rows]
    assert kinds == [
        "os",
        "hardware",
        *["interface"] * 6,
        "storage",
        "storage",
        "lsblk",  # P2-D8: the lsblk -J -b -d document, one line
        "export",
        "service",
        "listen",
    ]
    # P2-D7 B1: host-survey.sh reports `uname -n` as device_hostname on the os line (identity, not a fact)
    assert {k: v for k, v in rows[0]["facts"].items() if k != "device_hostname"} == DATASET["survey"]["os"]
    assert rows[0]["facts"]["device_hostname"]
    hw = rows[1]["facts"]
    assert set(hw) == {"cpu", "cpu_cores", "cpu_threads", "memory_mb", "arch", "vendor", "product"}
    assert {k: hw[k] for k in DATASET["survey"]["hardware"]} == DATASET["survey"]["hardware"]
    assert all(set(r["facts"]) == {"ifname", "ip", "mac", "addrs"} for r in rows[2:8])  # P2-D7 R5
    assert any(r["facts"]["ifname"] == "lo" for r in rows[2:8])
    assert all(set(r["facts"]) == {"mount", "fs", "size_mb"} for r in rows[8:10])
    gamma = HOSTS["mr-gamma-nas"]["storage"][0]
    assert rows[9]["facts"]["mount"] == gamma["mount"]
    assert rows[11]["facts"] == {"path": gamma["mount"], "rule": gamma["export_rule"]}
    assert set(rows[10]["facts"]) == {"blockdevices", "mmc_types"}
    from msm_inventory.ingest import survey

    assert survey.parse(text("survey.jsonl"), "mr-gamma-nas").facts["disks"] == DATASET["survey"]["disks"]


def test_dataset_hosts_carry_disks():
    """P2-D8: population data - every host has a disk list; gamma's comes from notes (nominal sizes, no device
    names), alpha's from a survey; the dataset survey section holds the disks of survey.jsonl."""
    assert all(isinstance(h["disks"], list) for h in DATASET["hosts"])
    gamma = HOSTS["mr-gamma-nas"]["disks"]
    assert [d.get("size_bytes") for d in gamma] == [4 * 10**12, 4 * 10**12, 500 * 10**9]
    assert all("name" not in d and {s["kind"] for s in d["sources"].values()} == {"notes"} for d in gamma)
    assert [d["kind"] for d in HOSTS["mr-alpha-server"]["disks"]] == ["nvme"]
    assert len(DATASET["survey"]["disks"]) == 3


def test_no_secret_shaped_values_in_any_fixture():
    from msm_inventory import secret_guard

    for name in FILES:
        for i, line in enumerate(text(name).split("\n")):
            assert not secret_guard.is_secret_value(line), f"{name}:{i + 1}"
