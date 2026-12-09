#!/usr/bin/env python3
"""Policy checks on rendered manifests (scripts/validate.sh; plan 1.12, AC14; T48).

Base rules of mr-jellyfin plus this chart's own (B18:c2):
  images      tag present, not "latest", @sha256 digest
  containers  not privileged, allowPrivilegeEscalation false, capabilities drop ALL,
              readOnlyRootFilesystem true
  pods        runAsNonRoot, seccompProfile RuntimeDefault (PSA restricted), no hostPath / hostNetwork /
              hostPID / hostIPC
  storage     every PV: reclaim policy Retain, mount options with `hard` and without `soft` (D1); every PV and
              PVC: helm.sh/resource-policy=keep and Argo CD Prune=false,Delete=false
  services    a LoadBalancer has externalTrafficPolicy Local, non-empty loadBalancerSourceRanges and the
              metallb.io/loadBalancerIPs annotation and allocateLoadBalancerNodePorts false; the PostgreSQL
              Services are ClusterIP only, without externalIPs / loadBalancer* / externalName / nodePort;
              every Service selector and NetworkPolicy podSelector names app.kubernetes.io/component
  argo        an Application has no finalizer (no cascading deletion of the storage objects)
  network     a default-deny ingress NetworkPolicy exists
  secrets     the `api` container never gets admin-, grafana- or backup-password (only the migrate
              initContainer does) and no whole Secret through envFrom
  postgres    the StatefulSet has exactly 1 replica
  pending     no value of the render contains PENDING( (a placeholder that slipped through)

Usage: policy_check.py RENDER.yaml... ; prints each violation, then `N objects checked, M violation(s)`;
exit 1 on any violation. Needs PyYAML.
"""

from __future__ import annotations

import sys

import yaml

KEEP = {"helm.sh/resource-policy": "keep", "argocd.argoproj.io/sync-options": "Prune=false,Delete=false"}
COMPONENT = "app.kubernetes.io/component"
API_FORBIDDEN_KEYS = {"admin-password", "grafana-password", "backup-password"}
PG_EXTERNAL_FIELDS = ("externalIPs", "loadBalancerIP", "loadBalancerSourceRanges", "externalName")
WORKLOADS = ("Deployment", "DaemonSet", "StatefulSet", "Job", "ReplicaSet")


def pod_spec(doc: dict) -> dict | None:
    kind, spec = doc.get("kind"), doc.get("spec") or {}
    if kind in WORKLOADS:
        return (spec.get("template") or {}).get("spec")
    if kind == "CronJob":
        return (((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}).get("spec")
    if kind == "Pod":
        return spec
    return None


def _image(cname: str, image: str) -> list[str]:
    errors = []
    ref = image.split("@")[0]
    last = ref.rsplit("/", 1)[-1]
    tag = last.rsplit(":", 1)[1] if ":" in last else ""
    if "@sha256:" not in image:
        errors.append(f"{cname}: image {image} has no @sha256 digest")
    if not tag or tag.lower() == "latest":
        errors.append(f"{cname}: image {image} must use a fixed tag (not latest)")
    return errors


def _container(cname: str, container: dict, pod_sc: dict) -> list[str]:
    errors = _image(cname, container.get("image", ""))
    sc = container.get("securityContext") or {}
    if sc.get("privileged"):
        errors.append(f"{cname}: privileged container")
    if sc.get("allowPrivilegeEscalation", True):
        errors.append(f"{cname}: allowPrivilegeEscalation must be false")
    if "ALL" not in ((sc.get("capabilities") or {}).get("drop") or []):
        errors.append(f"{cname}: capabilities must drop ALL")
    if sc.get("readOnlyRootFilesystem") is not True:
        errors.append(f"{cname}: readOnlyRootFilesystem must be true")
    if not sc.get("runAsNonRoot", pod_sc.get("runAsNonRoot")):
        errors.append(f"{cname}: runAsNonRoot must be true")
    seccomp = (sc.get("seccompProfile") or pod_sc.get("seccompProfile") or {}).get("type")
    if seccomp != "RuntimeDefault":
        errors.append(f"{cname}: seccompProfile RuntimeDefault required (PSA restricted)")
    return errors


def _api_secrets(cname: str, container: dict) -> list[str]:
    errors = []
    for env in container.get("env") or []:
        ref = (env.get("valueFrom") or {}).get("secretKeyRef") or {}
        if ref.get("key") in API_FORBIDDEN_KEYS:
            errors.append(
                f"{cname}: the api container must not get {ref['key']} (only the migrate initContainer)"
            )
    for source in container.get("envFrom") or []:
        if "secretRef" in source:
            errors.append(f"{cname}: envFrom secretRef hands a whole Secret to the api container")
    return errors


def _pod(name: str, doc: dict, spec: dict) -> list[str]:
    errors = []
    pod_sc = spec.get("securityContext") or {}
    for flag in ("hostNetwork", "hostPID", "hostIPC"):
        if spec.get(flag):
            errors.append(f"{name}: {flag} not allowed")
    for volume in spec.get("volumes") or []:
        if "hostPath" in volume:
            errors.append(f"{name}: hostPath volume {volume.get('name')} not allowed")
    for container in (spec.get("initContainers") or []) + (spec.get("containers") or []):
        cname = f"{name}/{container.get('name')}"
        errors += _container(cname, container, pod_sc)
    # Keyed on the container name, never on the workload's labels: a dropped or renamed object label must not
    # switch the rule off (B20:p1).
    for container in spec.get("containers") or []:
        if container.get("name") == "api":
            errors += _api_secrets(f"{name}/api", container)
    return errors


def _storage(name: str, doc: dict) -> list[str]:
    errors = []
    annotations = (doc.get("metadata") or {}).get("annotations") or {}
    for key, value in KEEP.items():
        if annotations.get(key) != value:
            errors.append(f"{name}: annotation {key}={value} missing")
    if doc["kind"] == "PersistentVolume":
        spec = doc.get("spec") or {}
        if spec.get("persistentVolumeReclaimPolicy") != "Retain":
            errors.append(f"{name}: persistentVolumeReclaimPolicy must be Retain")
        options = spec.get("mountOptions") or []
        if "hard" not in options or "soft" in options:
            errors.append(f"{name}: NFS mountOptions must contain hard and never soft (D1)")
    return errors


def _service(name: str, doc: dict) -> list[str]:
    errors = []
    spec = doc.get("spec") or {}
    meta = doc.get("metadata") or {}
    selector = spec.get("selector") or {}
    if selector and COMPONENT not in selector:
        errors.append(f"{name}: selector must name {COMPONENT} (one component only)")
    kind = spec.get("type", "ClusterIP")
    if selector.get(COMPONENT) == "postgres" and kind != "ClusterIP":
        errors.append(f"{name}: PostgreSQL is reachable in the cluster only (ClusterIP, not {kind})")
    if kind == "NodePort" and selector.get(COMPONENT) != "postgres":
        errors.append(f"{name}: NodePort Services are not used (LoadBalancer or ClusterIP)")
    if selector.get(COMPONENT) == "postgres":
        for field in PG_EXTERNAL_FIELDS:
            if spec.get(field):
                errors.append(f"{name}: PostgreSQL Service must not set {field} (cluster-internal only)")
        if any("nodePort" in (port or {}) for port in spec.get("ports") or []):
            errors.append(f"{name}: PostgreSQL Service must not set a nodePort (cluster-internal only)")
    if kind == "LoadBalancer":
        if spec.get("allocateLoadBalancerNodePorts") is not False:
            errors.append(
                f"{name}: LoadBalancer needs allocateLoadBalancerNodePorts false (no NodePort bypass)"
            )
        if spec.get("externalTrafficPolicy") != "Local":
            errors.append(
                f"{name}: LoadBalancer needs externalTrafficPolicy Local (source ranges see the client)"
            )
        if not spec.get("loadBalancerSourceRanges"):
            errors.append(f"{name}: LoadBalancer needs non-empty loadBalancerSourceRanges")
        if not (meta.get("annotations") or {}).get("metallb.io/loadBalancerIPs"):
            errors.append(f"{name}: LoadBalancer needs the metallb.io/loadBalancerIPs annotation")
    return errors


def _network_policy(name: str, doc: dict) -> list[str]:
    match = ((doc.get("spec") or {}).get("podSelector") or {}).get("matchLabels") or {}
    if match and COMPONENT not in match:
        return [f"{name}: podSelector must name {COMPONENT} (one component only)"]
    return []


def _default_deny(doc: dict) -> bool:
    spec = doc.get("spec") or {}
    return (
        doc.get("kind") == "NetworkPolicy"
        and not (spec.get("podSelector") or {})
        and "Ingress" in (spec.get("policyTypes") or [])
        and not spec.get("ingress")
    )


def _pending(name: str, value: object) -> list[str]:
    if isinstance(value, dict):
        return [e for v in value.values() for e in _pending(name, v)]
    if isinstance(value, list):
        return [e for v in value for e in _pending(name, v)]
    if isinstance(value, str) and "PENDING(" in value:
        return [f"{name}: a PENDING( placeholder is left in the render"]
    return []


def check(docs: list[dict], require_default_deny: bool = True) -> list[str]:
    errors: list[str] = []
    for doc in docs:
        kind = doc.get("kind")
        name = f"{kind}/{(doc.get('metadata') or {}).get('name')}"
        errors += sorted(set(_pending(name, doc)))
        if kind in ("PersistentVolume", "PersistentVolumeClaim"):
            errors += _storage(name, doc)
        elif kind == "Service":
            errors += _service(name, doc)
        elif kind == "NetworkPolicy":
            errors += _network_policy(name, doc)
        if kind == "Application" and (doc.get("metadata") or {}).get("finalizers"):
            errors.append(f"{name}: no finalizer (a resources-finalizer cascades a deletion to the data)")
        if kind == "StatefulSet" and (doc.get("spec") or {}).get("replicas") != 1:
            errors.append(f"{name}: PostgreSQL runs exactly 1 replica (replicas must be 1)")
        spec = pod_spec(doc)
        if spec:
            errors += _pod(name, doc, spec)
    if require_default_deny and not any(_default_deny(d) for d in docs):
        errors.append("NetworkPolicy: no default-deny ingress policy (empty podSelector, no ingress rule)")
    return errors


def main(paths: list[str]) -> int:
    if not paths:
        print("usage: policy_check.py RENDER.yaml...", file=sys.stderr)
        return 2
    docs: list[dict] = []
    for path in paths:
        with open(path, encoding="utf-8") as handle:
            docs.extend(d for d in yaml.safe_load_all(handle) if d)
    errors = check(docs)
    for error in errors:
        print(f"    {error}")
    print(f"    {len(docs)} objects checked, {len(errors)} violation(s)")
    return 1 if errors else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
