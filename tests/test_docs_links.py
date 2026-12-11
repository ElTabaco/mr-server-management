"""T52: the docs - every relative link resolves, and the required statements are present (plan 2.1 T52,
AC16; c3-a1, c2-p1, p4).

Links: every `[text](target)` in README.md and docs/*.md whose target is not a URL: the file exists (relative
to the linking file) and a `#anchor` names a heading of the target (GitHub slug rules).
"""

from __future__ import annotations

import re
from pathlib import Path

import pytest
import yaml

REPO = Path(__file__).resolve().parents[1]
DOCS = REPO / "docs"
REQUIRED = [
    "data-model.md",
    "api.md",
    "cli.md",
    "lock-model.md",
    "backup-restore.md",
    "decommission.md",
    "deploy-runbook.md",
    "decisions.md",
    "population.md",
]
LINK = re.compile(r"(?<!!)\[[^\]\n]*\]\(([^)\s]+)(?:\s+\"[^\"]*\")?\)")
FENCE = re.compile(r"^(```|~~~)")


def _markdown_files() -> list[Path]:
    return [REPO / "README.md", *sorted(DOCS.glob("*.md"))]


def _without_fences(text: str) -> list[str]:
    out, fenced = [], False
    for line in text.splitlines():
        if FENCE.match(line.strip()):
            fenced = not fenced
            continue
        if not fenced:
            out.append(line)
    return out


def _without_code(text: str) -> str:
    """Prose only: fenced blocks and inline code removed (a link inside code is no link)."""
    return "\n".join(re.sub(r"`[^`]*`", "", line) for line in _without_fences(text))


def slug(heading: str) -> str:
    text = re.sub(r"`", "", heading.strip().lower())
    text = re.sub(r"[^\w\- ]", "", text)
    return text.replace(" ", "-")


def anchors(path: Path) -> set[str]:
    seen: dict[str, int] = {}
    result = set()
    for line in _without_fences(path.read_text(encoding="utf-8")):  # headings keep their inline code text
        m = re.match(r"^#{1,6}\s+(.*?)\s*#*\s*$", line)
        if not m:
            continue
        base = slug(m.group(1))
        n = seen.get(base, 0)
        seen[base] = n + 1
        result.add(base if n == 0 else f"{base}-{n}")
    return result


def links() -> list[tuple[Path, str]]:
    found = []
    for path in _markdown_files():
        for target in LINK.findall(_without_code(path.read_text(encoding="utf-8"))):
            if re.match(r"^[a-z][a-z0-9+.-]*:", target):  # http:, https:, mailto:
                continue
            found.append((path, target))
    return found


def test_every_required_doc_exists():
    missing = [name for name in REQUIRED if not (DOCS / name).is_file()]
    assert missing == []


def test_the_link_checker_finds_links():
    assert len(links()) >= 30  # README + docs cross-link heavily; 0 would mean a broken regex


@pytest.mark.parametrize(("source", "target"), links(), ids=lambda v: str(v)[-60:])
def test_every_relative_link_resolves(source, target):
    file_part, _, anchor = target.partition("#")
    dest = (source.parent / file_part).resolve() if file_part else source
    assert dest.exists(), f"{source.name}: {target} -> missing {file_part}"
    if anchor and dest.suffix == ".md":
        assert anchor in anchors(dest), f"{source.name}: {target} -> no heading #{anchor}"


def test_the_slug_rules():
    assert slug("Where real values live") == "where-real-values-live"
    assert slug("`inventory` CLI (Hermes host)") == "inventory-cli-hermes-host"
    assert slug("G14 - switch (A1, D3)") == "g14---switch-a1-d3"


def _text(name: str) -> str:
    return (DOCS / name).read_text(encoding="utf-8")


def test_lock_model_states_no_break_glass_and_offline_relock():
    text = _text("lock-model.md")
    assert "no break-glass (accepted, D3)" in text
    assert "relock works offline" in text
    for word in ("LOCKED wins", "audit-cursor.json", "pending-purge.json", "msm-lock-sync", "flock"):
        assert word in text, word


def test_runbook_has_the_nfs_probe_freeze_diff_and_node_a_relock():
    text = _text("deploy-runbook.md")
    for gate in [f"G{n:02d}" for n in range(1, 21)]:
        assert f"### {gate}" in text, gate
    g05 = text.split("### G05", 1)[1].split("### G06", 1)[0]
    assert "initdb" in g05 and "999:999 700" in g05 and "root_squash" in g05
    g11 = text.split("### G11", 1)[1].split("### G12", 1)[0]
    assert "server-lock relock node-a" in g11 and "check node-a" in g11
    g14 = text.split("### G14", 1)[1].split("### G15", 1)[0]
    assert "inventory diff --from-files" in g14 and "freeze" in g14.lower()


def test_runbook_g14_steps_end_with_the_switch_and_unswitch_is_complete():
    text = _text("deploy-runbook.md")
    g14 = text.split("### G14", 1)[1].split("### G15", 1)[0]
    steps = re.findall(r"^(\d)\. ", g14, re.M)
    assert steps[:8] == [str(n) for n in range(1, 9)]
    last = g14.split("\n8. ", 1)[1]
    assert "inventory migration switch" in last
    assert "inventory migration switch" not in g14.split("\n8. ", 1)[0]
    unswitch = text.split("## Unswitch", 1)[1]
    ust = re.findall(r"^(\d)\. ", unswitch, re.M)
    assert ust[:7] == [str(n) for n in range(1, 8)]
    for word in (
        "install.py --rollback",
        "allow_live_write: false",
        "hermes cron remove",
        "manifest.json",
        "migration unswitch",
        "switched=false",
        "import --initial --replace",
        "inventory export --out",
    ):
        assert word in unswitch, word


def test_decommission_purges_the_pre_switch_copy_explicitly():
    text = _text("decommission.md")
    assert "install.py --drop-pre-switch" in text
    assert "inventory delete" in text and "--force" in text and "scrub" in text.lower()


def test_a_real_restore_revokes_temporary_on_the_recreated_database():
    """B20:d1: REVOKE TEMPORARY is a database privilege; a dump without --create does not carry it."""
    text = _text("backup-restore.md")
    step3 = text.split("\n3. Real restore:", 1)[1].split("\n4. ", 1)[0]
    assert "CREATE DATABASE msm OWNER msm_admin" in step3
    assert "REVOKE TEMPORARY ON DATABASE msm FROM PUBLIC" in step3
    assert "REVOKE TEMPORARY ON DATABASE msm_restore_test FROM PUBLIC" in step3


def test_the_runbook_offers_no_image_pull_secret_the_chart_lacks():
    """B20:d2: the chart has no imagePullSecrets value; D9 says the package is public."""
    chart = REPO / "kubernetes" / "chart"
    assert not any("imagePullSecret" in f.read_text(encoding="utf-8") for f in chart.rglob("*.yaml"))
    assert "imagePullSecret" not in _text("deploy-runbook.md")


def _argo_namespace_labels() -> dict:
    app = yaml.safe_load((REPO / "kubernetes" / "application.yaml").read_text(encoding="utf-8"))
    assert "CreateNamespace=true" in app["spec"]["syncPolicy"]["syncOptions"]
    return app["spec"]["syncPolicy"]["managedNamespaceMetadata"]["labels"]


def test_runbook_g07_precreates_the_namespace_with_exactly_the_argo_labels_before_the_secrets():
    """P2-D2: the Secrets of G07 need ns server-management before Argo CD creates it in G08. The runbook
    creates it first (server-side apply, so Argo CD can adopt its metadata) with exactly the
    managedNamespaceMetadata labels of kubernetes/application.yaml - PSA restricted from the first second."""
    text = _text("deploy-runbook.md")
    g07 = text.split("### G07", 1)[1].split("### G08", 1)[0]
    blocks = re.findall(r"^```yaml\n(.*?)^```", g07, re.M | re.S)
    namespaces = [d for b in blocks for d in yaml.safe_load_all(b) if d and d.get("kind") == "Namespace"]
    assert len(namespaces) == 1, namespaces
    ns = namespaces[0]
    assert ns["metadata"]["name"] == "server-management"
    assert ns["metadata"]["labels"] == _argo_namespace_labels()
    assert set(ns["metadata"]) == {"name", "labels"}
    assert "kubectl apply --server-side" in g07
    assert g07.index("kind: Namespace") < g07.index("server-management-db")
    assert g07.index("kind: Namespace") < g07.index("server-inventory-grafana-db")


def test_runbook_g08_verifies_that_argo_adopted_the_namespace():
    text = _text("deploy-runbook.md")
    g08 = text.split("### G08", 1)[1].split("### G09", 1)[0]
    assert "adopt" in g08 and "managedNamespaceMetadata" in g08
    assert "kubectl get namespace server-management" in g08 and "managedFields" in g08


def test_p2d7_r12_runbook_has_the_release_upgrade_order_and_data_model_names_0006():
    """Review R12 of PR #7: the release / upgrade order lives in the repo, not only in an evidence file."""
    text = _text("deploy-runbook.md")
    section = text.split("## Upgrade a released version", 1)[1].split("\n## ", 1)[0]
    for word in (
        "Tag",
        "Pin PR",
        "unlock window",
        "fresh successful backup",
        "NEVER pin back",
        "--upgrade-lib",
        "INSTALLED values",
        "never pruned",
        "--drop-pre-switch",
        "msm-survey/1",
        "by hand",
    ):
        assert word in section, word
    # P2-D9: 0007 exists now, so the recipe names the next free number
    assert "`0008_<name>.sql`" in _text("data-model.md")
    assert "`0007_<name>.sql`" not in _text("data-model.md")


def test_p2d9_docs_list_the_os_reporting_view():
    """P2-D9: data-model and README name reporting.os (0007) and its columns for the Grafana page."""
    model = _text("data-model.md")
    assert "0007_reporting_os.sql" in model
    roles = model.split("## Roles (0004)", 1)[1].split("\n## ", 1)[0]
    assert "`reporting.os`" in roles
    for col in ("group_name", "os_name", "os_version", "kernel", "arch"):
        assert f"`{col}`" in roles, col
    readme = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")
    assert "`0001`-`0007`" in readme and "`reporting.os`" in readme
