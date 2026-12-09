"""T48: scripts/policy_check.py, scripts/check-no-secrets.sh and scripts/check-readme-values.py (plan 1.12,
AC14, AC16; B18:c2, B17-n3).

policy_check runs on the chart rendered with ci/test-values.yaml (helm through run_tool on a copy of the
chart, see tests/test_chart_render.py) and must pass; each doctored render breaks exactly one rule and must
fail with that rule's message. check-no-secrets.sh passes on this repository and fails on planted credentials.
check-readme-values.py collects every value a user can set or must know (values.yaml keys, environment
variables, ports, mount paths, Secret names/keys, UID/GID, schedules) and reports each one README.md lacks.
"""

from __future__ import annotations

import copy
import importlib.util
import os
import shutil
import sys
from pathlib import Path

import pytest
import yaml
from subproc import REPO, run_tool
from test_chart_render import CHART, HELM, helm_template  # noqa: F401 - HELM skips/fails the module like there

POLICY = REPO / "scripts" / "policy_check.py"
NO_SECRETS = REPO / "scripts" / "check-no-secrets.sh"
README_CHECK = REPO / "scripts" / "check-readme-values.py"


def _load(name: str, path: Path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.fixture(scope="module")
def render(tmp_path_factory) -> list[dict]:
    tmp = tmp_path_factory.mktemp("render")
    shutil.copytree(CHART, tmp / "chart")
    res = helm_template(tmp)
    assert res.returncode == 0, res.stderr
    return [d for d in yaml.safe_load_all(res.stdout) if d]


@pytest.fixture(scope="module")
def pc():
    return _load("policy_check", POLICY)


def _find(docs, kind, name_part):
    return next(d for d in docs if d["kind"] == kind and name_part in d["metadata"]["name"])


def _pod(doc):
    if doc["kind"] == "CronJob":
        return doc["spec"]["jobTemplate"]["spec"]["template"]["spec"]
    return doc["spec"]["template"]["spec"]


def _container(doc, name):
    pod = _pod(doc)
    return next(c for c in pod.get("initContainers", []) + pod["containers"] if c["name"] == name)


def test_the_test_values_render_passes(pc, render):
    assert pc.check(render) == []


def test_the_cli_reports_counts_and_exit_codes(render, tmp_path):
    good = tmp_path / "good.yaml"
    good.write_text(yaml.safe_dump_all(render), encoding="utf-8")
    res = run_tool("python", [sys.executable, str(POLICY), str(good)], {}, tmp_path)
    assert res.returncode == 0 and "0 violation(s)" in res.stdout
    bad = copy.deepcopy(render)
    _find(bad, "PersistentVolume", "pgdata")["spec"]["persistentVolumeReclaimPolicy"] = "Delete"
    path = tmp_path / "bad.yaml"
    path.write_text(yaml.safe_dump_all(bad), encoding="utf-8")
    res = run_tool("python", [sys.executable, str(POLICY), str(path)], {}, tmp_path)
    assert res.returncode == 1 and "Retain" in res.stdout and "1 violation(s)" in res.stdout


def _image_latest(docs):
    c = _container(_find(docs, "StatefulSet", "postgres"), "postgres")
    c["image"] = "docker.io/library/postgres:latest@sha256:" + "a" * 64


def _image_no_digest(docs):
    c = _container(_find(docs, "Deployment", "api"), "api")
    c["image"] = c["image"].split("@")[0]


def _privileged(docs):
    _container(_find(docs, "CronJob", "backup"), "backup")["securityContext"]["privileged"] = True


def _escalation(docs):
    del _container(_find(docs, "Deployment", "api"), "migrate")["securityContext"]["allowPrivilegeEscalation"]


def _caps(docs):
    _container(_find(docs, "StatefulSet", "postgres"), "postgres")["securityContext"]["capabilities"] = {}


def _rw_rootfs(docs):
    _container(_find(docs, "Deployment", "api"), "api")["securityContext"]["readOnlyRootFilesystem"] = False


def _root(docs):
    _pod(_find(docs, "CronJob", "backup"))["securityContext"]["runAsNonRoot"] = False


def _seccomp(docs):
    del _pod(_find(docs, "Deployment", "api"))["securityContext"]["seccompProfile"]


def _host_path(docs):
    _pod(_find(docs, "StatefulSet", "postgres"))["volumes"].append(
        {"name": "h", "hostPath": {"path": "/tmp"}}
    )


def _host_network(docs):
    _pod(_find(docs, "Deployment", "api"))["hostNetwork"] = True


def _pv_delete(docs):
    _find(docs, "PersistentVolume", "backup")["spec"]["persistentVolumeReclaimPolicy"] = "Delete"


def _pv_keep(docs):
    del _find(docs, "PersistentVolume", "pgdata")["metadata"]["annotations"]["helm.sh/resource-policy"]


def _pvc_keep(docs):
    del _find(docs, "PersistentVolumeClaim", "backup")["metadata"]["annotations"][
        "argocd.argoproj.io/sync-options"
    ]


def _pv_soft(docs):
    opts = _find(docs, "PersistentVolume", "pgdata")["spec"]["mountOptions"]
    opts[opts.index("hard")] = "soft"


def _pv_no_hard(docs):
    _find(docs, "PersistentVolume", "backup")["spec"]["mountOptions"].remove("hard")


def _lb_cluster(docs):
    _find(docs, "Service", "-api")["spec"]["externalTrafficPolicy"] = "Cluster"


def _lb_open(docs):
    del _find(docs, "Service", "-api")["spec"]["loadBalancerSourceRanges"]


def _lb_no_ip(docs):
    del _find(docs, "Service", "-api")["metadata"]["annotations"]["metallb.io/loadBalancerIPs"]


def _pg_exposed(docs):
    _find(docs, "Service", "management-postgres")["spec"]["type"] = "NodePort"


def _admin_in_api(docs):
    env = _container(_find(docs, "Deployment", "api"), "api")["env"]
    env.append(
        {
            "name": "X",
            "valueFrom": {"secretKeyRef": {"name": "server-management-db", "key": "admin-password"}},
        }
    )


def _admin_in_unlabelled_api(docs):
    """B20:p1: the api-secrets rule keys on the container name, not on the workload object's labels."""
    deploy = _find(docs, "Deployment", "api")
    del deploy["metadata"]["labels"]["app.kubernetes.io/component"]
    _admin_in_api(docs)


def _secret_envfrom_in_api(docs):
    c = _container(_find(docs, "Deployment", "api"), "api")
    c["envFrom"] = [{"secretRef": {"name": "server-management-db"}}]


def _selector_without_component(docs):
    del _find(docs, "Service", "management-postgres")["spec"]["selector"]["app.kubernetes.io/component"]


def _policy_without_component(docs):
    sel = _find(docs, "NetworkPolicy", "-postgres")["spec"]["podSelector"]["matchLabels"]
    del sel["app.kubernetes.io/component"]


def _pg_replicas(docs):
    _find(docs, "StatefulSet", "postgres")["spec"]["replicas"] = 2


def _no_default_deny(docs):
    docs.remove(_find(docs, "NetworkPolicy", "default-deny"))


def _pending_left(docs):
    _find(docs, "Service", "-api")["metadata"]["annotations"]["metallb.io/loadBalancerIPs"] = (
        "PENDING(deploy)"
    )


def _pg_external_ip(docs):
    _find(docs, "Service", "management-postgres")["spec"]["externalIPs"] = ["192.0.2.9"]


def _pg_node_port(docs):
    _find(docs, "Service", "postgres-headless")["spec"]["ports"][0]["nodePort"] = 30432


def _lb_node_ports(docs):
    del _find(docs, "Service", "-api")["spec"]["allocateLoadBalancerNodePorts"]


def _app_finalizer(docs):
    app = yaml.safe_load((REPO / "kubernetes" / "application.yaml").read_text())
    app["metadata"]["finalizers"] = ["resources-finalizer.argocd.argoproj.io"]
    docs.append(app)


DOCTORED = {
    "latest": (_image_latest, "fixed tag"),
    "no-digest": (_image_no_digest, "@sha256"),
    "privileged": (_privileged, "privileged"),
    "escalation": (_escalation, "allowPrivilegeEscalation"),
    "caps": (_caps, "drop ALL"),
    "rw-rootfs": (_rw_rootfs, "readOnlyRootFilesystem"),
    "root": (_root, "runAsNonRoot"),
    "seccomp": (_seccomp, "seccompProfile"),
    "hostpath": (_host_path, "hostPath"),
    "hostnetwork": (_host_network, "hostNetwork"),
    "pv-delete": (_pv_delete, "Retain"),
    "pv-keep": (_pv_keep, "helm.sh/resource-policy"),
    "pvc-keep": (_pvc_keep, "argocd.argoproj.io/sync-options"),
    "pv-soft": (_pv_soft, "hard"),
    "pv-no-hard": (_pv_no_hard, "hard"),
    "lb-cluster": (_lb_cluster, "externalTrafficPolicy"),
    "lb-open": (_lb_open, "loadBalancerSourceRanges"),
    "lb-no-ip": (_lb_no_ip, "metallb.io/loadBalancerIPs"),
    "pg-exposed": (_pg_exposed, "ClusterIP"),
    "admin-in-api": (_admin_in_api, "admin-password"),
    "envfrom-in-api": (_secret_envfrom_in_api, "envFrom"),
    "admin-in-unlabelled-api": (_admin_in_unlabelled_api, "admin-password"),  # B20:p1
    "svc-selector": (_selector_without_component, "app.kubernetes.io/component"),
    "np-selector": (_policy_without_component, "app.kubernetes.io/component"),
    "pg-replicas": (_pg_replicas, "replicas"),
    "no-default-deny": (_no_default_deny, "default-deny"),
    "pending": (_pending_left, "PENDING"),
    "pg-external-ip": (_pg_external_ip, "externalIPs"),  # B19:l8
    "pg-node-port": (_pg_node_port, "nodePort"),
    "lb-node-ports": (_lb_node_ports, "allocateLoadBalancerNodePorts"),  # B19:l4
    "app-finalizer": (_app_finalizer, "finalizer"),  # B19:l8
}


def test_the_application_manifest_passes(pc):
    app = yaml.safe_load((REPO / "kubernetes" / "application.yaml").read_text())
    assert pc.check([app], require_default_deny=False) == []


@pytest.mark.parametrize("rule", sorted(DOCTORED))
def test_each_doctored_render_fails_its_rule(pc, render, rule):
    doctor, word = DOCTORED[rule]
    docs = copy.deepcopy(render)
    doctor(docs)
    errors = pc.check(docs)
    assert errors, rule
    assert any(word in e for e in errors), errors


def test_the_migrate_init_container_may_hold_the_admin_password(pc, render):
    """Plan 1.12: the migrate initContainer gets admin/app/grafana/backup; only the api container may not."""
    env = _container(_find(render, "Deployment", "api"), "migrate")["env"]
    assert any((e.get("valueFrom") or {}).get("secretKeyRef", {}).get("key") == "admin-password" for e in env)
    assert pc.check(render) == []


# ---------------------------------------------------------------- check-no-secrets.sh


def _secrets_repo(tmp_path: Path, name: str, content: str) -> Path:
    root = tmp_path / "scan"
    (root / "scripts").mkdir(parents=True)
    shutil.copy2(NO_SECRETS, root / "scripts" / "check-no-secrets.sh")
    target = root / name
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return root


def _no_secrets(tmp_path: Path, root: Path):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "LC_ALL": "C"}
    return run_tool("bash", ["bash", str(root / "scripts" / "check-no-secrets.sh"), str(root)], env, tmp_path)


def test_check_no_secrets_passes_on_this_repo(tmp_path):
    env = {"PATH": os.environ.get("PATH", "/usr/bin:/bin"), "HOME": str(tmp_path), "LC_ALL": "C"}
    res = run_tool("bash", ["bash", str(NO_SECRETS), str(REPO)], env, tmp_path, cwd=REPO)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "OK" in res.stdout


@pytest.mark.parametrize(
    ("name", "content"),
    [
        ("values.yaml", "db:\n  password: " + "Zq8xLw2Pv9Rt4Ys\n"),
        ("k8s/secret.yml", "token: '" + "abcdefghijklmnop0123'\n"),
        ("tool.sh", 'API_TOKEN="' + 'q1w2e3r4t5y6"\n'),
        ("tool.py", 'db_password = "' + 'S3cr3tValue99"\n'),
        (
            "k8s/dump.yaml",
            "metadata:\n  annotations:\n    kubectl.kubernetes.io/" + "last-applied-configuration: x\n",
        ),
        ("k8s/secret.yaml", "kind: Secret\nstringData:\n  rw-token: " + "abcdefghijk\n"),
        ("notes.md", "token " + "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4O5p6Q7r8\n"),
    ],
)
def test_check_no_secrets_fails_on_planted_credentials(tmp_path, name, content):
    res = _no_secrets(tmp_path, _secrets_repo(tmp_path, name, content))
    assert res.returncode == 1, res.stdout


def test_check_no_secrets_allows_references_and_placeholders(tmp_path):
    content = (
        "env:\n  - name: MSM_API_RW_TOKEN\n    valueFrom:\n      secretKeyRef:\n"
        "        name: server-management-api\n        key: rw-token\n"
        "password: ${SERVER_INVENTORY_DB_PASSWORD}\n"
    )
    root = _secrets_repo(tmp_path, "values.yaml", content)
    (root / "tool.sh").write_text(
        'TOKEN="$(cat "$TOKEN_FILE")"\npassword="${PGPASSWORD:-}"\n', encoding="utf-8"
    )
    res = _no_secrets(tmp_path, root)
    assert res.returncode == 0, res.stdout


# ---------------------------------------------------------------- check-readme-values.py


@pytest.fixture(scope="module")
def rv():
    return _load("check_readme_values", README_CHECK)


def test_readme_values_collects_every_kind_of_value(rv, render):
    found = rv.collect(REPO, render)
    for category, token in [
        ("values", "api.image.repository"),
        ("values", "nfs.mountOptions"),
        ("values", "backup.keep"),
        ("env", "MSM_API_RW_TOKEN"),
        ("env", "MSM_DB_ADMIN_PASSWORD"),
        ("env", "SERVER_MANAGEMENT_API_URL"),
        ("env", "MSM_CONFIG"),
        ("env", "VALUES_FILE"),
        ("env", "MSM_REGISTRY_TOKEN"),
        ("env", "PGDATA_OWNER"),
        ("port", "8080"),
        ("port", "5432"),
        ("path", "/var/lib/postgresql/18/docker"),
        ("secret", "server-management-db/admin-password"),
        ("secret", "server-management-api/rw-token"),
        ("uid", "10001"),
        ("uid", "999"),
        ("schedule", "30 3 * * *"),
    ]:
        assert token in found.get(category, set()), (category, token, sorted(found.get(category, set()))[:20])


def test_readme_values_reports_each_missing_value_and_exits_1(rv, render, tmp_path, capsys):
    readme = tmp_path / "README.md"
    readme.write_text("# nothing documented\n", encoding="utf-8")
    assert rv.main(["--repo", str(REPO), "--readme", str(readme)], docs=render) == 1
    out = capsys.readouterr().out
    assert "missing env MSM_API_RW_TOKEN" in out and "missing values api.image.repository" in out


def test_readme_values_passes_when_every_value_is_documented(rv, render, tmp_path, capsys):
    found = rv.collect(REPO, render)
    readme = tmp_path / "README.md"
    readme.write_text("\n".join(f"`{t}`" for v in found.values() for t in sorted(v)) + "\n", encoding="utf-8")
    assert rv.main(["--repo", str(REPO), "--readme", str(readme)], docs=render) == 0
    assert "0 missing" in capsys.readouterr().out


def test_readme_values_takes_only_shell_inputs_not_local_variables(rv, tmp_path):
    """A `${NAME:-x}` of a variable the script assigns itself (STATE=$(...)) is no input; a self-default
    (NAME="${NAME:-x}") or a never-assigned name is."""
    (tmp_path / "scripts").mkdir()
    (tmp_path / "scripts" / "a.sh").write_text(
        'IN_ONE="${IN_ONE:-1}"\nLOCAL=$(date)\necho "${LOCAL:-none} ${IN_TWO:-2} ${IN_THREE:?x}"\n',
        encoding="utf-8",
    )
    assert rv._shell_env(tmp_path) == {"IN_ONE", "IN_TWO", "IN_THREE"}
