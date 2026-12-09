"""T44/T45 (and later chart tasks): kubernetes/chart rendered with helm, checked as data (plan 1.12; a4, e10).

helm runs through run_tool's bash kind on a COPY of the chart under tmp (no cluster: empty kubeconfig, helm
homes under tmp). The YAML loader refuses duplicate keys (PyYAML would silently keep the last one). helm is
found via $HELM, PATH or /opt/data/cache/tools/bin/helm; without it the module is skipped locally and FAILS
in CI.
"""

from __future__ import annotations

import os
import re
import shutil
from pathlib import Path

import pytest
import yaml
from subproc import run_tool

REPO = Path(__file__).resolve().parent.parent
CHART = REPO / "kubernetes" / "chart"
FN = "mr-server-management"
NS = "server-management"
SECRET_DB = "server-management-db"
SECRET_API = "server-management-api"


def _helm() -> str | None:
    for cand in (os.environ.get("HELM"), shutil.which("helm"), "/opt/data/cache/tools/bin/helm"):
        if cand and os.path.isfile(cand) and os.access(cand, os.X_OK):
            return cand
    return None


HELM = _helm()
if HELM is None:
    if os.environ.get("CI"):
        pytest.fail("helm is required in CI (tests/test_chart_render.py)", pytrace=False)
    pytest.skip("helm not found ($HELM, PATH, /opt/data/cache/tools/bin/helm)", allow_module_level=True)


class _NoDupLoader(yaml.SafeLoader):
    pass


def _no_dup_mapping(loader, node, deep=False):
    keys = [loader.construct_object(k, deep=deep) for k, _ in node.value]
    dups = sorted({k for k in keys if keys.count(k) > 1})
    if dups:
        raise yaml.constructor.ConstructorError(None, None, f"duplicate key(s) {dups}", node.start_mark)
    return yaml.SafeLoader.construct_mapping(loader, node, deep=deep)


_NoDupLoader.add_constructor(yaml.resolver.BaseResolver.DEFAULT_MAPPING_TAG, _no_dup_mapping)

_CMD = (
    'export KUBECONFIG="$PWD/kubeconfig" HELM_CACHE_HOME="$PWD/.helm/cache" '
    'HELM_CONFIG_HOME="$PWD/.helm/config" HELM_DATA_HOME="$PWD/.helm/data"; : > "$KUBECONFIG"; '
    f'exec "$HELM" template {FN} chart --namespace {NS} "$@"'
)


@pytest.fixture(scope="module")
def chart_tmp(tmp_path_factory):
    tmp = tmp_path_factory.mktemp("chart")
    shutil.copytree(CHART, tmp / "chart")
    return tmp


def helm_template(tmp: Path, *args: str, test_values: bool = True):
    argv = ["bash", "-c", _CMD, "helm-template"]
    if test_values:
        argv += ["-f", "chart/ci/test-values.yaml"]
    argv += list(args)
    return run_tool("bash", argv, {"HELM": HELM}, tmp, cwd=tmp, timeout=120)


def render(tmp: Path, *args: str) -> list[dict]:
    res = helm_template(tmp, *args)
    assert res.returncode == 0, res.stderr
    return [d for d in yaml.load_all(res.stdout, Loader=_NoDupLoader) if d]


def fails_with(tmp: Path, *args: str, test_values: bool = True) -> str:
    res = helm_template(tmp, *args, test_values=test_values)
    assert res.returncode != 0, "render passed"
    return res.stderr


@pytest.fixture(scope="module")
def docs(chart_tmp):
    return render(chart_tmp)


def one(docs, kind, name):
    found = [d for d in docs if d["kind"] == kind and d["metadata"]["name"] == name]
    assert len(found) == 1, f"{kind}/{name}: {len(found)}"
    return found[0]


def pod_spec(workload):
    spec = workload["spec"]
    if workload["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    return spec["template"]["spec"]


def pod_labels(workload):
    spec = workload["spec"]
    if workload["kind"] == "CronJob":
        spec = spec["jobTemplate"]["spec"]
    return spec["template"]["metadata"]["labels"]


def env_of(container) -> dict:
    return {e["name"]: e.get("value", e.get("valueFrom")) for e in container.get("env", [])}


def secret_refs(container) -> set[tuple[str, str]]:
    refs = set()
    for e in container.get("env", []):
        ref = (e.get("valueFrom") or {}).get("secretKeyRef")
        if ref:
            refs.add((ref["name"], ref["key"]))
    for src in container.get("envFrom", []):
        if "secretRef" in src:
            refs.add((src["secretRef"]["name"], "*"))
    return refs


def matches(selector: dict, labels: dict) -> bool:
    return all(labels.get(k) == v for k, v in selector.items())


# ---------------------------------------------------------------- T44: storage + PostgreSQL


def test_t44_inventory_two_pv_two_pvc_one_statefulset_two_postgres_services(docs):
    kinds = [d["kind"] for d in docs]
    assert kinds.count("PersistentVolume") == 2 and kinds.count("PersistentVolumeClaim") == 2
    assert kinds.count("StatefulSet") == 1
    pg = sorted(
        d["metadata"]["name"] for d in docs if d["kind"] == "Service" and "postgres" in d["metadata"]["name"]
    )
    assert pg == [f"{FN}-postgres", f"{FN}-postgres-headless"]
    assert "Secret" not in kinds


@pytest.mark.parametrize(("name", "mode"), [("pgdata", "ReadWriteOnce"), ("backup", "ReadWriteMany")])
def test_t44_static_nfs_pv_retain_keep_hard_mount_bound_to_its_claim(docs, name, mode):
    pv = one(docs, "PersistentVolume", f"{FN}-{name}")
    pvc = one(docs, "PersistentVolumeClaim", f"{FN}-{name}")
    keep = {"helm.sh/resource-policy": "keep", "argocd.argoproj.io/sync-options": "Prune=false,Delete=false"}
    for obj in (pv, pvc):
        assert keep.items() <= obj["metadata"]["annotations"].items()
        assert obj["spec"]["accessModes"] == [mode] and obj["spec"]["storageClassName"] == ""
    assert pv["spec"]["persistentVolumeReclaimPolicy"] == "Retain"
    assert pv["spec"]["mountOptions"] == ["nfsvers=4.1", "hard", "timeo=600", "retrans=3"]
    assert pv["spec"]["nfs"] == {
        "server": "nfs.example.invalid",
        "path": f"/export/server-management/{name}",
        "readOnly": False,
    }
    assert pv["spec"]["claimRef"] == {"namespace": NS, "name": f"{FN}-{name}"}
    assert pvc["spec"]["volumeName"] == f"{FN}-{name}" and pvc["metadata"]["namespace"] == NS


def test_t44_postgres_statefulset(docs):
    sts = one(docs, "StatefulSet", f"{FN}-postgres")
    spec = pod_spec(sts)
    (c,) = spec["containers"]
    assert sts["spec"]["replicas"] == 1 and sts["spec"]["serviceName"] == f"{FN}-postgres-headless"
    assert matches(sts["spec"]["selector"]["matchLabels"], pod_labels(sts))
    assert c["image"].startswith("docker.io/library/postgres:18.") and "-trixie@sha256:" in c["image"]
    assert spec["securityContext"]["runAsUser"] == 999 and spec["securityContext"]["runAsGroup"] == 999
    assert c["securityContext"]["readOnlyRootFilesystem"] is True
    assert spec["terminationGracePeriodSeconds"] == 60 and spec["automountServiceAccountToken"] is False
    env = env_of(c)
    assert env["PGDATA"] == "/var/lib/postgresql/18/docker"
    assert env["POSTGRES_USER"] == "msm_admin" and env["POSTGRES_DB"] == "msm"
    assert secret_refs(c) == {(SECRET_DB, "admin-password")}
    assert {m["mountPath"] for m in c["volumeMounts"]} == {
        "/var/lib/postgresql/18/docker",
        "/var/run/postgresql",
        "/tmp",
        "/dev/shm",
    }
    vols = {v["name"]: v for v in spec["volumes"]}
    assert vols["pgdata"]["persistentVolumeClaim"]["claimName"] == f"{FN}-pgdata"
    for probe in ("startupProbe", "readinessProbe", "livenessProbe"):
        assert c[probe]["exec"]["command"][0] == "pg_isready"
    assert c["resources"] == {"requests": {"cpu": "100m", "memory": "256Mi"}, "limits": {"memory": "1Gi"}}


# ---------------------------------------------------------------- P2-D3: server-prepared PGDATA
PGDATA = "/var/lib/postgresql/18/docker"
PGDATA_CHECK = CHART / "files" / "pgdata-check.sh"


def _pgdata_mounts(container) -> list[dict]:
    return [m for m in container["volumeMounts"] if m["name"] == "pgdata"]


def test_p2d3_pgdata_is_the_mounted_pv_root_so_the_entrypoint_creates_no_directory(docs):
    """P2-D3: with all_squash every directory a client creates is root-owned, so PostgreSQL refuses it. PGDATA
    must be the server-prepared PV root itself (no subPath, no parent mount the entrypoint would mkdir in)."""
    sts = one(docs, "StatefulSet", f"{FN}-postgres")
    spec = pod_spec(sts)
    c = _container(spec, "postgres")
    assert env_of(c)["PGDATA"] == PGDATA
    (mount,) = _pgdata_mounts(c)
    assert mount["mountPath"] == PGDATA and "subPath" not in mount and "subPathExpr" not in mount
    assert not mount.get("readOnly")
    for m in c["volumeMounts"]:
        if m["name"] != "pgdata":
            assert not PGDATA.startswith(m["mountPath"].rstrip("/") + "/"), m
    pv = one(docs, "PersistentVolume", f"{FN}-pgdata")
    assert pv["spec"]["nfs"]["path"] == "/export/server-management/pgdata"


def test_p2d3_pgdata_check_init_container_runs_the_chart_script_as_999_without_root(docs):
    sts = one(docs, "StatefulSet", f"{FN}-postgres")
    spec = pod_spec(sts)
    (init,) = spec["initContainers"]
    assert init["name"] == "pgdata-check"
    assert init["image"] == _container(spec, "postgres")["image"]
    assert init["command"] == ["sh", "-c", PGDATA_CHECK.read_text(encoding="utf-8"), "pgdata-check"]
    assert env_of(init) == {"PGDATA": PGDATA, "PGDATA_OWNER": "999:999"}
    (mount,) = _pgdata_mounts(init)
    assert mount["mountPath"] == PGDATA and mount["readOnly"] is True and "subPath" not in mount
    assert [m["name"] for m in init["volumeMounts"]] == ["pgdata"]
    psc = spec["securityContext"]
    assert psc["runAsNonRoot"] is True and psc["runAsUser"] == 999 and psc["runAsGroup"] == 999
    sc = init["securityContext"]
    assert sc["readOnlyRootFilesystem"] is True and sc["allowPrivilegeEscalation"] is False
    assert sc["capabilities"] == {"drop": ["ALL"]} and sc["privileged"] is False
    assert "runAsUser" not in sc and "runAsGroup" not in sc
    assert init["resources"]["limits"]["memory"] and init["resources"]["requests"]["cpu"]


def test_p2d3_pgdata_owner_follows_the_postgres_security_context(chart_tmp):
    out = render(
        chart_tmp,
        "--set",
        "postgres.securityContext.runAsUser=1999",
        "--set",
        "postgres.securityContext.runAsGroup=2999",
    )
    (init,) = pod_spec(one(out, "StatefulSet", f"{FN}-postgres"))["initContainers"]
    assert env_of(init)["PGDATA_OWNER"] == "1999:2999"


def _check(tmp: Path, pgdata: str, owner: str):
    shutil.copy(PGDATA_CHECK, tmp / "pgdata-check.sh")
    return run_tool(
        "bash",
        ["bash", "-c", "exec sh ./pgdata-check.sh"],
        {"PGDATA": pgdata, "PGDATA_OWNER": owner},
        tmp,
        cwd=tmp,
        timeout=30,
    )


def _me() -> str:
    return f"{os.getuid()}:{os.getgid()}"


def test_p2d3_pgdata_check_passes_for_the_expected_owner_and_mode_0700(tmp_path):
    data = tmp_path / "pgdata"
    data.mkdir()
    data.chmod(0o700)
    res = _check(tmp_path, str(data), _me())
    assert res.returncode == 0, res.stderr
    assert f"OK: PGDATA {data} is {_me()} 700" in res.stdout


@pytest.mark.parametrize("mode", [0o750, 0o755, 0o777, 0o500])
def test_p2d3_pgdata_check_fails_readably_on_a_wrong_mode(tmp_path, mode):
    data = tmp_path / "pgdata"
    data.mkdir()
    data.chmod(mode)
    try:
        res = _check(tmp_path, str(data), _me())
    finally:
        data.chmod(0o700)
    assert res.returncode == 1, res.stdout
    assert f"FAIL: PGDATA {data} is {_me()} {mode:o}, expected {_me()} 700" in res.stderr
    assert "install -d -o" in res.stderr and "G05" in res.stderr


def test_p2d3_pgdata_check_fails_readably_on_a_wrong_owner(tmp_path):
    data = tmp_path / "pgdata"
    data.mkdir()
    data.chmod(0o700)
    other = f"{os.getuid() + 1}:{os.getgid()}"
    res = _check(tmp_path, str(data), other)
    assert res.returncode == 1, res.stdout
    assert f"FAIL: PGDATA {data} is {_me()} 700, expected {other} 700" in res.stderr
    assert "all_squash" in res.stderr and "wrong ownership" in res.stderr


def test_p2d3_pgdata_check_fails_when_pgdata_is_missing(tmp_path):
    res = _check(tmp_path, str(tmp_path / "absent"), _me())
    assert res.returncode == 1
    assert f"FAIL: PGDATA {tmp_path / 'absent'} is not a directory" in res.stderr


@pytest.mark.parametrize(
    ("pgdata", "owner"),
    [("", "999:999"), ("relative/dir", "999:999"), ("/x", "999"), ("/x", ""), ("/x", "9:x")],
)
def test_p2d3_pgdata_check_refuses_bad_settings(tmp_path, pgdata, owner):
    res = _check(tmp_path, pgdata, owner)
    assert res.returncode == 2 and "pgdata-check: " in res.stderr


def test_p2d3_docs_prepare_pgdata_on_the_server_and_list_the_self_check():
    runbook = (REPO / "docs" / "deploy-runbook.md").read_text(encoding="utf-8")
    g05 = runbook.split("### G05", 1)[1].split("### G06", 1)[0]
    assert "install -d -o 999 -g 999 -m 0700" in g05 and "stat -c '%u:%g %a'" in g05
    assert "all_squash" in g05 and "pgdata-check" in g05 and PGDATA in g05
    readme = (REPO / "README.md").read_text(encoding="utf-8")
    for token in ("PGDATA_OWNER", "pgdata-check", "install -d -o 999 -g 999 -m 0700", f"| `{PGDATA}` |"):
        assert token in readme, token


def test_t44_values_yaml_only_render_fails_on_nfs_server(chart_tmp):
    assert "PENDING(deploy): nfs.server" in fails_with(chart_tmp, test_values=False)


@pytest.mark.parametrize(
    ("setting", "message"),
    [
        ("nfs.server=", "PENDING(deploy): nfs.server"),
        ("nfs.basePath=", "PENDING(deploy): nfs.basePath"),
        ("nfs.basePath=relative/dir", "nfs.basePath must be an absolute path"),
    ],
)
def test_t44_storage_values_are_required(chart_tmp, setting, message):
    assert message in fails_with(chart_tmp, "--set-string", setting)


def test_t44_mount_options_must_keep_hard(chart_tmp):
    assert "must contain hard" in fails_with(chart_tmp, "--set", "nfs.mountOptions={nfsvers=4.1,soft}")
    # B19:l2: with both, the later option wins for NFS - soft is refused whatever else is in the list
    assert "never soft" in fails_with(chart_tmp, "--set", "nfs.mountOptions={nfsvers=4.1,hard,soft}")


# ---------------------------------------------------------------- T45: API Deployment, LB, NetworkPolicy


@pytest.fixture(scope="module")
def api(docs):
    return one(docs, "Deployment", f"{FN}-api")


def _container(pod, name, key="containers"):
    (c,) = [c for c in pod.get(key, []) if c["name"] == name]
    return c


def test_t45_api_container_gets_only_the_app_password_and_the_tokens(api):
    c = _container(pod_spec(api), "api")
    assert secret_refs(c) == {(SECRET_DB, "app-password"), (SECRET_API, "rw-token"), (SECRET_API, "ro-token")}
    text = yaml.safe_dump(c)
    for word in ("admin-password", "grafana-password", "backup-password", "MSM_DB_ADMIN"):
        assert word not in text
    env = env_of(c)
    assert (
        env["MSM_DB_HOST"] == f"{FN}-postgres"
        and env["MSM_DB_PORT"] == "5432"
        and env["MSM_DB_NAME"] == "msm"
    )
    assert env["MSM_DB_APP_USER"] == "msm_app" and env["MSM_LOG_LEVEL"] == "info"
    assert set(env) == {
        "MSM_DB_HOST",
        "MSM_DB_PORT",
        "MSM_DB_NAME",
        "MSM_DB_APP_USER",
        "MSM_DB_APP_PASSWORD",
        "MSM_API_RW_TOKEN",
        "MSM_API_RO_TOKEN",
        "MSM_LOG_LEVEL",
    }


def test_t45_migrate_init_container_runs_python_m_msm_api_migrate_with_all_role_passwords(api):
    spec = pod_spec(api)
    (init,) = spec["initContainers"]
    assert init["name"] == "migrate"
    assert init["command"] == ["python", "-m", "msm_api.migrate"]
    assert init["image"] == _container(spec, "api")["image"]
    assert secret_refs(init) == {
        (SECRET_DB, "admin-password"),
        (SECRET_DB, "app-password"),
        (SECRET_DB, "grafana-password"),
        (SECRET_DB, "backup-password"),
    }
    env = env_of(init)
    assert env["MSM_DB_ADMIN_USER"] == "msm_admin" and env["MSM_MIGRATIONS_DIR"] == "/app/migrations"
    assert env["MSM_MIGRATE_WAIT_SECONDS"] == "300" and env["MSM_DB_HOST"] == f"{FN}-postgres"
    assert not any(k.startswith("MSM_API_") for k in env)


def test_t45_probes_livez_and_health(api):
    c = _container(pod_spec(api), "api")
    assert c["livenessProbe"]["httpGet"] == {"path": "/livez", "port": "http"}
    assert c["readinessProbe"]["httpGet"] == {"path": "/health", "port": "http"}
    assert c["ports"] == [{"name": "http", "containerPort": 8080, "protocol": "TCP"}]


def test_t45_api_deployment_shape(api):
    spec = pod_spec(api)
    assert api["spec"]["replicas"] == 1 and api["spec"]["strategy"] == {"type": "Recreate"}
    assert matches(api["spec"]["selector"]["matchLabels"], pod_labels(api))
    assert spec["securityContext"]["runAsUser"] == 10001 and spec["securityContext"]["runAsNonRoot"] is True
    assert spec["automountServiceAccountToken"] is False
    for c in spec["containers"] + spec["initContainers"]:
        sc = c["securityContext"]
        assert sc["readOnlyRootFilesystem"] is True and sc["allowPrivilegeEscalation"] is False
        assert sc["capabilities"] == {"drop": ["ALL"]}
        assert "@sha256:" in c["image"]
    ann = api["spec"]["template"]["metadata"]["annotations"]
    assert ann == {
        "prometheus.io/scrape": "true",
        "prometheus.io/port": "8080",
        "prometheus.io/path": "/metrics",
    }
    c = _container(spec, "api")
    assert c["resources"] == {"requests": {"cpu": "50m", "memory": "128Mi"}, "limits": {"memory": "512Mi"}}


def test_t45_loadbalancer_local_with_source_ranges(docs, api):
    svc = one(docs, "Service", f"{FN}-api")
    assert svc["spec"]["type"] == "LoadBalancer" and svc["spec"]["externalTrafficPolicy"] == "Local"
    assert svc["spec"]["loadBalancerSourceRanges"] == ["192.0.2.0/24"]
    assert svc["metadata"]["annotations"]["metallb.io/loadBalancerIPs"] == "192.0.2.80"
    assert svc["spec"]["ports"] == [{"name": "http", "port": 8080, "targetPort": "http", "protocol": "TCP"}]
    assert matches(svc["spec"]["selector"], pod_labels(api))


@pytest.mark.parametrize(
    ("key", "template"),
    [
        ("service.loadBalancerIP", "service-api.yaml"),
        ("service.loadBalancerSourceRanges", "service-api.yaml"),
        ("networkPolicy.lanCidrs", "networkpolicy.yaml"),
        ("api.image.tag", "deployment-api.yaml"),
    ],
)
def test_t45_required_values_fail_with_pending(chart_tmp, key, template):
    empty = "null" if key.endswith(("Ranges", "Cidrs")) else ""
    err = fails_with(chart_tmp, "--set", f"{key}={empty}")
    assert f"PENDING(deploy): {key}" in err and f"templates/{template}:" in err


@pytest.mark.parametrize(
    ("setting", "message"),
    [
        ("service.loadBalancerIP=192.0.2.800", "service.loadBalancerIP must be an IPv4 address"),
        ("service.loadBalancerSourceRanges[0]=0.0.0.0/0", "service.loadBalancerSourceRanges"),
        ("service.loadBalancerSourceRanges[0]=192.0.2.0", "service.loadBalancerSourceRanges"),
        ("networkPolicy.lanCidrs[0]=192.0.2.0/33", "networkPolicy.lanCidrs"),
        ("networkPolicy.lanCidrs[0]=0.0.0.0/0", "networkPolicy.lanCidrs"),
    ],
)
def test_t45_addresses_are_checked(chart_tmp, setting, message):
    assert message in fails_with(chart_tmp, "--set-string", setting)


def _policies(docs):
    return {d["metadata"]["name"]: d for d in docs if d["kind"] == "NetworkPolicy"}


def test_t45_default_deny_ingress(docs):
    deny = _policies(docs)[f"{FN}-default-deny-ingress"]
    assert deny["spec"] == {"podSelector": {}, "policyTypes": ["Ingress"]}


def test_t45_api_ingress_lan_and_monitoring_on_8080_only(docs, api):
    pol = _policies(docs)[f"{FN}-api"]
    assert pol["spec"]["policyTypes"] == ["Ingress"]
    assert matches(pol["spec"]["podSelector"]["matchLabels"], pod_labels(api))
    (rule,) = pol["spec"]["ingress"]
    assert rule["ports"] == [{"protocol": "TCP", "port": 8080}]
    assert rule["from"] == [
        {"ipBlock": {"cidr": "192.0.2.0/24"}},
        {
            "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
            "podSelector": {"matchLabels": {"app": "prometheus"}},  # B19:l5: the scraper only
        },
    ]


def test_t45_postgres_ingress_api_backup_and_grafana_only(docs, api):
    pol = _policies(docs)[f"{FN}-postgres"]
    sts = one(docs, "StatefulSet", f"{FN}-postgres")
    assert pol["spec"]["policyTypes"] == ["Ingress"]
    assert matches(pol["spec"]["podSelector"]["matchLabels"], pod_labels(sts))
    assert not matches(pol["spec"]["podSelector"]["matchLabels"], pod_labels(api))
    (rule,) = pol["spec"]["ingress"]
    assert rule["ports"] == [{"protocol": "TCP", "port": 5432}]
    peers = rule["from"]
    assert len(peers) == 3
    api_peer, backup_peer, grafana_peer = peers
    assert (
        matches(api_peer["podSelector"]["matchLabels"], pod_labels(api))
        and "namespaceSelector" not in api_peer
    )
    assert backup_peer["podSelector"]["matchLabels"]["app.kubernetes.io/component"] == "backup"
    assert grafana_peer == {
        "namespaceSelector": {"matchLabels": {"kubernetes.io/metadata.name": "monitoring"}},
        "podSelector": {"matchLabels": {"app": "grafana"}},
    }


def test_t45_every_policy_selects_pods_of_this_release_only(docs):
    for name, pol in _policies(docs).items():
        if name.endswith("default-deny-ingress"):
            continue
        assert pol["spec"]["podSelector"]["matchLabels"]["app.kubernetes.io/instance"] == FN


# ---------------------------------------------------------------- B19 rework (chart LOWs, restore Job)


def test_b19_l1_postgres_pod_template_has_no_version_or_chart_label(docs):
    # a chart or API release must not change the PostgreSQL pod template (no restart of the database)
    sts = one(docs, "StatefulSet", f"{FN}-postgres")
    labels = pod_labels(sts)
    assert labels == {**sts["spec"]["selector"]["matchLabels"], "app": FN}
    assert "helm.sh/chart" not in yaml.safe_dump(sts["spec"]["template"])
    assert "app.kubernetes.io/version" not in yaml.safe_dump(sts["spec"]["template"])
    assert {"helm.sh/chart", "app.kubernetes.io/version"} <= set(sts["metadata"]["labels"])


def test_b19_l3_every_value_the_api_template_reads_is_in_values_yaml():
    api = yaml.safe_load((CHART / "values.yaml").read_text())["api"]
    assert api["migrateWaitSeconds"] == 300 and api["logLevel"] == "info"


def test_b19_l3_api_port_is_the_port_the_image_binds(chart_tmp):
    assert "api.port must be 8080" in fails_with(chart_tmp, "--set", "api.port=8081")


def test_b19_l4_no_node_ports_and_loadbalancer_only(docs, chart_tmp):
    svc = one(docs, "Service", f"{FN}-api")
    assert svc["spec"]["allocateLoadBalancerNodePorts"] is False
    assert "service.type must be LoadBalancer" in fails_with(chart_tmp, "--set", "service.type=NodePort")


def test_b19_l6_backup_job_has_a_connect_timeout(docs):
    cj = one(docs, "CronJob", f"{FN}-backup")
    assert env_of(_container(pod_spec(cj), "backup"))["PGCONNECT_TIMEOUT"] == "15"


def test_b19_l8_postgres_services_are_cluster_internal_only(docs):
    for name in (f"{FN}-postgres", f"{FN}-postgres-headless"):
        spec = one(docs, "Service", name)["spec"]
        assert spec.get("type", "ClusterIP") == "ClusterIP", name
        for field in ("externalIPs", "loadBalancerIP", "loadBalancerSourceRanges", "externalName"):
            assert field not in spec, (name, field)
        assert all("nodePort" not in p for p in spec["ports"]), name


def test_b19_l8_application_has_no_cascading_finalizer():
    app = yaml.safe_load((REPO / "kubernetes" / "application.yaml").read_text())
    assert "finalizers" not in app["metadata"]


# B19:r3 - the restore Job (kubernetes/restore-job.yaml): applied by hand while Argo CD auto-sync is
# suspended, outside the chart so Argo CD never creates, reverts or prunes it.

RESTORE_JOB = REPO / "kubernetes" / "restore-job.yaml"


@pytest.fixture(scope="module")
def restore_job():
    (job,) = [d for d in yaml.load_all(RESTORE_JOB.read_text(), Loader=_NoDupLoader) if d]
    return job


def test_b19_r3_restore_job_pods_pass_the_postgres_network_policy(docs, restore_job):
    peers = _policies(docs)[f"{FN}-postgres"]["spec"]["ingress"][0]["from"]
    backup_peer = next(
        p
        for p in peers
        if p.get("podSelector", {}).get("matchLabels", {}).get("app.kubernetes.io/component") == "backup"
    )
    assert restore_job["kind"] == "Job" and restore_job["metadata"]["namespace"] == NS
    assert matches(
        backup_peer["podSelector"]["matchLabels"], restore_job["spec"]["template"]["metadata"]["labels"]
    )


def test_b19_r3_restore_job_object_is_not_tracked_by_argo(restore_job):
    # label tracking uses app.kubernetes.io/instance on the top-level object; the pods have an ownerReference
    labels = restore_job["metadata"].get("labels", {})
    assert "app.kubernetes.io/instance" not in labels
    assert not any(
        k.startswith("argocd.argoproj.io/") for k in restore_job["metadata"].get("annotations", {})
    )


def test_b19_r3_restore_job_runs_restore_sh_as_admin_with_the_chart_objects(docs, restore_job):
    cj = one(docs, "CronJob", f"{FN}-backup")
    backup_pod = pod_spec(cj)
    spec = restore_job["spec"]
    pod = spec["template"]["spec"]
    (c,) = pod["containers"]
    assert spec["backoffLimit"] == 0 and pod["restartPolicy"] == "Never"
    assert c["image"] == _container(backup_pod, "backup")["image"]
    assert c["command"] == ["bash", "/scripts/restore.sh"]
    assert c["args"][-1].startswith("/backup/msm-") and "--force" not in c["args"]
    env = env_of(c)
    assert env["PGUSER"] == "msm_admin" and env["PGHOST"] == f"{FN}-postgres" and env["PGPORT"] == "5432"
    assert env["PGDATABASE"] == "msm_restore_test"  # the drill target; a real restore names a fresh database
    assert secret_refs(c) == {(SECRET_DB, "admin-password")}
    assert pod["securityContext"] == backup_pod["securityContext"]
    assert c["securityContext"] == _container(backup_pod, "backup")["securityContext"]
    assert pod["automountServiceAccountToken"] is False
    vols = {v["name"]: v for v in pod["volumes"]}
    assert vols["scripts"]["configMap"]["name"] == f"{FN}-scripts"
    assert vols["backup"]["persistentVolumeClaim"]["claimName"] == f"{FN}-backup"
    mounts = {m["mountPath"]: m for m in c["volumeMounts"]}
    assert mounts["/backup"].get("readOnly") is True and mounts["/scripts"]["readOnly"] is True


def test_g02_default_values_pin_the_released_api_image_by_digest(chart_tmp):
    """G02: values.yaml pins the released API image (tag = Chart appVersion, sha256 digest); a render with
    only the environment values (no api.image override) pulls repository:tag@digest in the api and migrate
    containers."""
    values = yaml.safe_load((CHART / "values.yaml").read_text(encoding="utf-8"))["api"]["image"]
    chart = yaml.safe_load((CHART / "Chart.yaml").read_text(encoding="utf-8"))
    assert re.fullmatch(r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)", values["tag"]), values["tag"]
    assert values["tag"] == chart["appVersion"]
    assert re.fullmatch(r"sha256:[0-9a-f]{64}", values["digest"]), values["digest"]
    env_only = yaml.safe_load((CHART / "ci" / "test-values.yaml").read_text(encoding="utf-8"))
    env_only.pop("api")
    vf = chart_tmp / "env-only-values.yaml"
    vf.write_text(yaml.safe_dump(env_only), encoding="utf-8")
    res = helm_template(chart_tmp, "-f", vf.name, test_values=False)
    assert res.returncode == 0, res.stderr
    docs = [d for d in yaml.load_all(res.stdout, Loader=_NoDupLoader) if d]
    spec = pod_spec(one(docs, "Deployment", f"{FN}-api"))
    want = f"{values['repository']}:{values['tag']}@{values['digest']}"
    assert _container(spec, "api")["image"] == want
    assert _container(spec, "migrate", key="initContainers")["image"] == want
