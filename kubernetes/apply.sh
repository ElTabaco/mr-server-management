#!/bin/bash
# Register / update the mr-server-management Argo CD Application. Argo CD then reconciles the Helm chart in
# kubernetes/chart from Git (values.yaml). The environment values (NFS server and path, LoadBalancer IP, source
# ranges, LAN CIDRs) are NOT in Git: this script reads them from VALUES_FILE and embeds them as
# spec.source.helm.valuesObject. Run on the kubectl host; the script self-locates.
#
#   kubernetes/apply.sh            kubectl apply --dry-run=server, then kubectl apply
#   kubernetes/apply.sh --print    print the generated manifest, no cluster access
#   kubernetes/apply.sh --diff     kubectl diff against the live object, changes nothing
#
# Env:   VALUES_FILE  REQUIRED, no default: the deploy-time values file OUTSIDE the repository (B18-D1;
#                     README "Where real values live": e.g. /opt/data/server-management/deploy/values-production.yaml,
#                     mode 0600, with a backed-up copy in the deploy/ folder of the app's NFS directory).
# Needs: bash, awk, sed, grep, kubectl (not for --print). No yq / PyYAML needed.
#
# VALUES_FILE rules: plain YAML block maps (comments allowed), no "---"/"..." document markers,
# no tabs, every top-level line is "key:". The REQUIRED_KEYS below must be set and non-empty.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
VALUES_FILE="${VALUES_FILE:-}"
APP_TEMPLATE="$SCRIPT_DIR/application.yaml"
MARKER='@@VALUES_OBJECT@@'
NAMESPACE=server-management
APP=mr-server-management

# Keys that must come from VALUES_FILE (dotted paths; plan 1.12). Without them the chart fails with
# PENDING(deploy): <key> (Argo CD ComparisonError) - this script names them before anything is applied.
REQUIRED_KEYS=(
    nfs.server
    nfs.basePath
    service.loadBalancerIP
    service.loadBalancerSourceRanges
    networkPolicy.lanCidrs
)

usage() {
    sed -n '2,17p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//'
    exit 2
}
die() {
    echo "apply.sh: $*" >&2
    exit 1
}

MODE="apply"
for arg in "$@"; do
    case "$arg" in
        --print) MODE="print" ;;
        --diff) MODE="diff" ;;
        -h | --help) usage ;;
        *)
            echo "apply.sh: unknown argument: $arg" >&2
            usage
            ;;
    esac
done

# ── Validate VALUES_FILE ──
[ -n "$VALUES_FILE" ] || die "VALUES_FILE is required (no default; the file lives outside the repository - README \"Where real values live\")"
[ -f "$VALUES_FILE" ] || die "VALUES_FILE not found: $VALUES_FILE"
[ -s "$VALUES_FILE" ] || die "VALUES_FILE is empty: $VALUES_FILE"
VALUES="$(sed 's/\r$//' "$VALUES_FILE")"
content="$(printf '%s\n' "$VALUES" | grep -Ev '^[[:space:]]*(#|$)' || true)"
[ -n "$content" ] || die "VALUES_FILE has no values (only comments/blank lines): $VALUES_FILE"
if printf '%s\n' "$VALUES" | grep -nE '^(---|\.\.\.)([[:space:]]|$)' >&2; then
    die "VALUES_FILE must be a single YAML map: remove the document marker(s) above"
fi
if printf '%s\n' "$VALUES" | grep -n "$(printf '\t')" >&2; then
    die "VALUES_FILE contains tab characters (YAML indentation must be spaces)"
fi
if printf '%s\n' "$content" | grep -Ev '^( |-( |$)|[A-Za-z0-9_."'"'"'/-]+:( |$))' >&2; then
    die "VALUES_FILE: every top-level line must be a 'key:' map entry (offending lines above)"
fi
first_line="${content%%$'\n'*}"
printf '%s\n' "$first_line" | grep -qE '^[A-Za-z0-9_."'"'"'/-]+:( |$)' ||
    die "VALUES_FILE must start with a top-level 'key:' map entry (not a list or scalar)"

# Dotted paths of all map keys that are set (non-empty scalar/flow value or nested children),
# one per line. Block maps and block lists; flow values ({...}/[...]) count unless empty.
set_keys="$(printf '%s\n' "$VALUES" | awk -v sq="'" '
    BEGIN {
        keyre = "^[A-Za-z0-9_.\"" sq "/-]+:( |$)"
        emptyre = "^(\\{\\}|\\[\\]|\"\"|" sq sq "|~|null|Null|NULL)$"
    }
    function path(i, p) { p = key[1]; for (i = 2; i <= depth; i++) p = p "." key[i]; return p }
    /^[ ]*(#|$)/ { next }
    {
        match($0, /^ */); ind = RLENGTH; line = substr($0, ind + 1)
        if (line ~ /^-( |$)/) {                   # list item: the parent key has content
            if (pending != "") { print pending; pending = "" }
            next
        }
        if (!match(line, keyre)) next
        k = substr(line, 1, RLENGTH); sub(/:[ ]?$/, "", k); gsub("[\"" sq "]", "", k)
        v = substr(line, RLENGTH + 1); sub(/[ ]+#.*$/, "", v); gsub(/^[ ]+|[ ]+$/, "", v)
        sub(/^#.*$/, "", v)                       # `key: # comment` is an empty value (B19:l7)
        if (pending != "" && ind > pind) print pending
        pending = ""
        while (depth > 0 && ind <= indent[depth]) depth--
        depth++; key[depth] = k; indent[depth] = ind
        if (v == "") { pending = path(); pind = ind }
        else if (v !~ emptyre) print path()
    }
')"
missing=()
for k in "${REQUIRED_KEYS[@]}"; do
    printf '%s\n' "$set_keys" | grep -qxF "$k" || missing+=("$k")
done
[ "${#missing[@]}" -eq 0 ] || die "VALUES_FILE $VALUES_FILE lacks required non-empty key(s): ${missing[*]}"

# ── Build the manifest: the marker line becomes "valuesObject:" + VALUES_FILE indented below it ──
grep -q "$MARKER" "$APP_TEMPLATE" || die "marker $MARKER not found in $APP_TEMPLATE"
manifest() {
    printf '%s\n' "$VALUES" | awk -v marker="$MARKER" -v tmpl="$APP_TEMPLATE" '
        { vals[++n] = $0 }
        END {
            while ((getline line < tmpl) > 0) {
                if (index(line, marker)) {
                    match(line, /^ */); pad = substr(line, 1, RLENGTH)
                    print pad "valuesObject:"
                    for (i = 1; i <= n; i++) print (vals[i] == "" ? "" : pad "  " vals[i])
                } else print line
            }
        }'
}

# Name the cluster before anything is compared or applied (B19:l7): apply / diff use the current context.
show_context() {
    local ctx
    ctx="$(kubectl config current-context 2> /dev/null)" || die "no current kubectl context"
    echo "apply.sh: kubectl context: $ctx"
}

case "$MODE" in
    print)
        manifest
        exit 0
        ;;
    diff)
        show_context
        rc=0
        manifest | kubectl diff -f - || rc=$?
        # kubectl diff: 0 = no differences, 1 = differences shown, >1 = error
        [ "$rc" -le 1 ] || die "kubectl diff failed (exit $rc)"
        [ "$rc" -eq 1 ] || echo "apply.sh: no differences"
        exit 0
        ;;
esac

show_context
manifest | kubectl apply --dry-run=server -f - > /dev/null || die "server-side dry run failed, nothing applied"
manifest | kubectl apply -f -

# ── Verification (non-fatal) ──
echo ""
echo "=== Argo CD Application ==="
kubectl get applications -n argocd | grep -E "NAME|$APP" || true

echo ""
echo "=== Pods ==="
kubectl get pods -n "$NAMESPACE" -o wide || true

echo ""
echo "=== Services ==="
kubectl get svc -n "$NAMESPACE" || true

echo ""
echo "=== PVC / PV ==="
kubectl get pvc -n "$NAMESPACE" || true
kubectl get pv | grep -E "NAME|$APP" || true
