#!/usr/bin/env bash
# Static validation of the repository (plan 1.13, AC1, AC14, AC16; T49). No cluster access, nothing is applied.
#
# Usage:   scripts/validate.sh
#          PROD_VALUES=/path/outside/the/repo/values-production.yaml STRICT=1 scripts/validate.sh   (before deploy)
# Env:     K8S_VERSION   Kubernetes version for kubeconform (default 1.37.2 = the cluster's)
#          PROD_VALUES   the deploy-time values file OUTSIDE the repository (README "Where real values live").
#                        Unset = the production render is skipped (CI). Rendered as values.yaml + PROD_VALUES.
#          STRICT=1      the production values must render completely (no PENDING) - run before a deploy
#          PYTHON        interpreter with PyYAML (default python3)
#          SHELLCHECK    shellcheck binary (default: shellcheck on PATH)
#          HADOLINT      hadolint binary (default: hadolint on PATH)
#          LEAK_DENYLIST local leak-guard denylist (outside the repo); set = the tree is scanned for real terms
#          MSM_DB_HOST + MSM_DB_ADMIN_USER (+ MSM_DB_PORT, MSM_DB_NAME, MSM_DB_ADMIN_PASSWORD / PGPASSFILE):
#                        a FRESH database for the image-layout smoke (scripts/image-layout-smoke.sh)
#          CI            set (GitHub Actions) = a missing optional tool or smoke database is a FAIL, not a WARN
# Needs:   helm, kubeconform, PyYAML. Optional locally (WARN when missing, FAIL in CI): shellcheck, hadolint,
#          yamllint, actionlint, ruff, the smoke database.
# Output:  one PASS / WARN / FAIL (/ SKIP) line per check; `VALIDATION PASSED` or `VALIDATION FAILED: N check(s)`
#          (exit 1). Exit 2 = a required tool is missing.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
CHART="$ROOT/kubernetes/chart"
RELEASE=mr-server-management
NAMESPACE=server-management
K8S_VERSION="${K8S_VERSION:-1.37.2}"
STRICT="${STRICT:-0}"
PYTHON="${PYTHON:-python3}"
OUT="$(mktemp -d)"
trap 'rm -rf "$OUT"' EXIT
export KUBECONFIG="$OUT/kubeconfig" # helm never reads a real cluster config
: > "$KUBECONFIG"

failures=0
pass() { echo "  PASS  $*"; }
warn() { echo "  WARN  $*"; }
skip() { echo "  SKIP  $*"; }
bad() {
    echo "  FAIL  $*"
    failures=$((failures + 1))
}
step() { echo "==> $*"; }
have() { command -v "$1" > /dev/null 2>&1; }
optional_missing() { # $1 what: a FAIL in CI, a WARN locally
    if [ -n "${CI:-}" ]; then bad "$1 (required in CI)"; else warn "$1"; fi
}

for tool in helm kubeconform; do
    have "$tool" || {
        echo "missing required tool: $tool"
        exit 2
    }
done
"$PYTHON" -c 'import yaml' 2> /dev/null || {
    echo "missing PyYAML for $PYTHON"
    exit 2
}

# CRD schemas from a pinned CRDs-catalog commit (B20:w4), not from its moving main branch.
KC=(kubeconform -strict -summary -kubernetes-version "$K8S_VERSION"
    -schema-location default
    -schema-location 'https://raw.githubusercontent.com/datreeio/CRDs-catalog/b47880ea17febcd167ee477066b2dee882a5c37a/{{.Group}}/{{.ResourceKind}}_{{.ResourceAPIVersion}}.json')
template() { helm template "$RELEASE" "$CHART" --namespace "$NAMESPACE" "$@"; }

step "helm lint (test values)"
if helm lint "$CHART" --strict -f "$CHART/ci/test-values.yaml" > "$OUT/lint.txt" 2>&1; then
    pass "helm lint --strict"
else
    cat "$OUT/lint.txt"
    bad "helm lint"
fi

# Without external values every environment value is missing: helm lint (lint mode logs `fail` instead of
# stopping) must report exactly the PENDING(deploy) keys - as a SET (B18-n1: sort -u) - and nothing else.
step "PENDING(deploy) keys without external values"
EXPECTED_PENDING="api.image.digest api.image.tag networkPolicy.lanCidrs nfs.basePath nfs.server service.loadBalancerIP service.loadBalancerSourceRanges"
helm lint "$CHART" > "$OUT/lint-bare.txt" 2>&1 || true
pending="$(sed -n 's/.*PENDING(deploy): \([A-Za-z0-9_.]*\).*/\1/p' "$OUT/lint-bare.txt" | sort -u | tr '\n' ' ' | sed 's/ $//')"
others="$(grep -c 'funcMap fail' "$OUT/lint-bare.txt" || true)"
fails="$(grep 'funcMap fail' "$OUT/lint-bare.txt" | grep -vc 'PENDING(deploy): ' || true)"
if [ "$pending" = "$EXPECTED_PENDING" ] && [ "$fails" = "0" ]; then
    pass "exactly the $(wc -w <<< "$pending") PENDING(deploy) keys ($others lint-mode messages, $fails other failures)"
else
    echo "    got: $pending (other failures: $fails)"
    bad "PENDING(deploy) key set differs from: $EXPECTED_PENDING"
fi

step "helm template (test values: every optional feature on)"
if template -f "$CHART/ci/test-values.yaml" > "$OUT/ci.yaml" 2> "$OUT/ci.err"; then
    if grep -q 'PENDING(' "$OUT/ci.yaml"; then
        bad "render test values: a PENDING placeholder is left in the render (B17-n3)"
    else
        pass "render test values ($(grep -c '^kind:' "$OUT/ci.yaml") objects, no PENDING)"
    fi
else
    cat "$OUT/ci.err"
    bad "render test values"
fi

step "helm template (production values)"
PROD_RENDERED=0
if [ -z "${PROD_VALUES:-}" ]; then
    skip "PROD_VALUES not set (the deploy-time values file is outside the repository; README \"Where real values live\")"
elif [ ! -s "$PROD_VALUES" ]; then
    bad "PROD_VALUES file missing or empty"
elif template -f "$CHART/values.yaml" -f "$PROD_VALUES" > "$OUT/prod.yaml" 2> "$OUT/prod.err"; then
    pass "render production values ($(grep -c '^kind:' "$OUT/prod.yaml") objects)"
    PROD_RENDERED=1
elif grep -q 'PENDING(' "$OUT/prod.err" && [ "$STRICT" != "1" ]; then
    warn "production values incomplete: $(grep -o 'PENDING([^)]*): [A-Za-z0-9_.]*' "$OUT/prod.err" | head -1)"
else
    grep -o 'PENDING([^)]*): [A-Za-z0-9_.]*\|Error: .*' "$OUT/prod.err" | head -5 || true
    bad "render production values"
fi

# kubernetes/apply.sh builds the Application with spec.source.helm.valuesObject from a values file: the
# embedded valuesObject must render exactly like passing the same file with -f (no value lost or changed).
step "kubernetes/apply.sh --print (generated Argo CD Application)"
apply_print() { # $1 label, $2 values file
    local label="$1" vf="$2"
    if VALUES_FILE="$vf" bash "$ROOT/kubernetes/apply.sh" --print > "$OUT/app-$label.yaml" 2> "$OUT/app-$label.err" &&
        "$PYTHON" - "$OUT/app-$label.yaml" "$OUT/vo-$label.yaml" << 'EOF' &&
import sys, yaml
docs = [d for d in yaml.safe_load_all(open(sys.argv[1])) if d]
app = next(d for d in docs if d["metadata"]["name"] == "mr-server-management")
helm = app["spec"]["source"]["helm"]
assert helm["valueFiles"] == ["values.yaml"], helm["valueFiles"]
assert isinstance(helm.get("valuesObject"), dict) and helm["valuesObject"], "valuesObject missing"
yaml.safe_dump(helm["valuesObject"], open(sys.argv[2], "w"))
EOF
        template -f "$CHART/values.yaml" -f "$OUT/vo-$label.yaml" > "$OUT/vo-$label.render" &&
        template -f "$CHART/values.yaml" -f "$vf" > "$OUT/f-$label.render" &&
        cmp -s "$OUT/vo-$label.render" "$OUT/f-$label.render"; then
        pass "apply.sh --print ($label): valuesObject renders identically to -f"
    else
        cat "$OUT/app-$label.err" 2> /dev/null
        bad "apply.sh --print ($label)"
    fi
}
apply_print test "$CHART/ci/test-values.yaml"
[ "$PROD_RENDERED" = "1" ] && apply_print prod "$PROD_VALUES"
if (env -u VALUES_FILE bash "$ROOT/kubernetes/apply.sh" --print > /dev/null 2> "$OUT/novf.err"); then
    bad "apply.sh without VALUES_FILE must refuse (B18-D1)"
else
    if grep -q 'VALUES_FILE is required' "$OUT/novf.err"; then
        pass "apply.sh without VALUES_FILE refuses (no default path)"
    else
        bad "apply.sh without VALUES_FILE: unexpected message"
    fi
fi

step "kubeconform (Kubernetes $K8S_VERSION schemas + Argo CD CRD)"
manifests=("$OUT/ci.yaml" "$OUT/app-test.yaml" "$ROOT/kubernetes/restore-job.yaml")
[ "$PROD_RENDERED" = "1" ] && manifests+=("$OUT/prod.yaml" "$OUT/app-prod.yaml")
if "${KC[@]}" "${manifests[@]}"; then pass "kubeconform"; else bad "kubeconform"; fi

step "policy checks (pinned images, PSA restricted, Retain + hard NFS, LB rules, no admin secret in api)"
policy_inputs=("$OUT/ci.yaml" "$OUT/app-test.yaml" "$ROOT/kubernetes/restore-job.yaml")
[ "$PROD_RENDERED" = "1" ] && policy_inputs+=("$OUT/prod.yaml")
if "$PYTHON" "$ROOT/scripts/policy_check.py" "${policy_inputs[@]}"; then pass "policy checks"; else bad "policy checks"; fi

step "Dockerfile + image layout"
HADOLINT="${HADOLINT:-$(command -v hadolint || true)}"
if [ -n "$HADOLINT" ]; then
    if "$HADOLINT" --config "$ROOT/.hadolint.yaml" "$ROOT/Dockerfile"; then pass "hadolint"; else bad "hadolint"; fi
else
    optional_missing "hadolint not installed, Dockerfile not linted"
fi
if [ -n "${MSM_DB_HOST:-}" ] && [ -n "${MSM_DB_ADMIN_USER:-}" ]; then
    mkdir "$OUT/smoke"
    if MSM_SMOKE_PYTHON="${MSM_SMOKE_PYTHON:-$PYTHON}" bash "$ROOT/scripts/image-layout-smoke.sh" "$OUT/smoke" > "$OUT/smoke.txt" 2>&1; then
        pass "image-layout smoke ($(grep -c ' 200' "$OUT/smoke.txt") HTTP checks)"
    else
        cat "$OUT/smoke.txt"
        bad "image-layout smoke"
    fi
else
    optional_missing "image-layout smoke skipped: MSM_DB_HOST / MSM_DB_ADMIN_USER of a fresh database not set"
fi

step "shell scripts"
mapfile -t shell_scripts < <(find "$ROOT/scripts" "$ROOT/kubernetes" "$ROOT/survey" -name '*.sh' -type f | sort)
syntax_ok=1
for script in "${shell_scripts[@]}"; do
    bash -n "$script" || {
        bad "bash -n ${script#"$ROOT"/}"
        syntax_ok=0
    }
done
[ "$syntax_ok" = "1" ] && pass "bash -n (${#shell_scripts[@]} files)"
SHELLCHECK="${SHELLCHECK:-$(command -v shellcheck || true)}"
if [ -n "$SHELLCHECK" ]; then
    if (cd "$ROOT" && "$SHELLCHECK" -x "${shell_scripts[@]}"); then
        pass "shellcheck (${#shell_scripts[@]} files)"
    else
        bad "shellcheck"
    fi
else
    optional_missing "shellcheck not installed, only bash -n run"
fi

step "python"
mapfile -t py_tools < <(find "$ROOT/scripts" -name '*.py' -type f | sort)
py_tools+=("$ROOT/cli/inventory" "$ROOT/hermes/server-lock" "$ROOT/hermes/server-registry" "$ROOT/hermes/install.py")
if "$PYTHON" - "${py_tools[@]}" << 'EOF'; then
import sys
for path in sys.argv[1:]:
    compile(open(path, encoding="utf-8").read(), path, "exec")
EOF
    pass "compile (${#py_tools[@]} tools)"
else
    bad "python compile"
fi
if have ruff; then
    if (cd "$ROOT" && ruff check --quiet . && ruff format --check --quiet .); then pass "ruff check + format"; else bad "ruff"; fi
else
    optional_missing "ruff not installed"
fi

step "yamllint"
if have yamllint; then
    if yamllint -c "$ROOT/.yamllint" "$ROOT"; then pass "yamllint"; else bad "yamllint"; fi
else
    optional_missing "yamllint not installed"
fi

step "GitHub workflows"
if [ -d "$ROOT/.github/workflows" ]; then
    if have actionlint; then
        if (cd "$ROOT" && actionlint); then pass "actionlint"; else bad "actionlint"; fi
    else
        optional_missing "actionlint not installed, workflows not linted"
    fi
else
    skip "no .github/workflows"
fi

step "secret scan"
if bash "$ROOT/scripts/check-no-secrets.sh" "$ROOT"; then pass "no secrets"; else bad "secret scan"; fi

step "real-value guard (no home-lab IPs / NAS names / NFS exports in tracked files)"
if bash "$ROOT/scripts/check-no-real-values.sh" "$ROOT"; then pass "no real values"; else bad "real-value guard"; fi

step "leak guard (local denylist)"
if [ -n "${LEAK_DENYLIST:-}" ]; then
    if "$PYTHON" "$ROOT/scripts/leak-guard.py" scan --denylist "$LEAK_DENYLIST" --repo "$ROOT" --tree; then
        pass "leak-guard tree scan"
    else
        bad "leak-guard tree scan"
    fi
else
    skip "LEAK_DENYLIST not set (the denylist is local only; never in CI)"
fi

step "README documents every value"
if "$PYTHON" "$ROOT/scripts/check-readme-values.py" --repo "$ROOT" --render "$OUT/ci.yaml" > "$OUT/readme.txt"; then
    pass "$(tail -1 "$OUT/readme.txt")"
else
    head -20 "$OUT/readme.txt"
    bad "check-readme-values: $(tail -1 "$OUT/readme.txt")"
fi

echo
if [ "$failures" -eq 0 ]; then
    echo "VALIDATION PASSED"
else
    echo "VALIDATION FAILED: $failures check(s)"
    exit 1
fi
