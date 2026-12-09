#!/usr/bin/env bash
# CI guard: no hardcoded credentials in the repository (T48; mr-jellyfin's check plus this repo's rules).
# Usage: scripts/check-no-secrets.sh [root]   (default: the repository of this script)
# Scans tracked files (git ls-files; every file when ROOT is no git work tree). Prints file:line and the rule,
# NEVER the matched text. Exit 0 clean, 1 finding(s).
# Rules:
#   yaml-literal     YAML key password/token/api_key/secret_key with a literal value of >= 12 characters
#   script-literal   a credential-named variable assigned a quoted literal of >= 6 characters in a script
#   token-shape      a well-known token shape (GitHub ghp_/gho_/ghu_/ghs_/ghr_, github_pat_, AWS AKIA..., a
#                    PEM private key block)
#   secret-manifest  a Secret manifest with data/stringData (Secrets are created at deploy time, never in Git)
#   nfs-server-ip    an NFS server given as a private IPv4 address
#   live-dump        a committed live-state dump (kubectl last-applied-configuration annotation)
# References are fine: secretKeyRef / valueFrom / ${VAR} / $(cat FILE) / os.environ / placeholders; so are NAMES
# (an UPPER_SNAKE variable or secret name, the chart's Secret names, `noqa: S105`-marked lines).
# Excluded: this file and tests/data/secret_corpus.json (the secret-shape test corpus, synthetic by design).
set -euo pipefail
shopt -s lastpipe # report() runs at the end of pipelines and must set `fail` in this shell

ROOT="$(cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}" && pwd)"
cd "$ROOT"
if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    mapfile -d '' all < <(git ls-files -z)
else
    mapfile -d '' all < <(find . -type f -not -path './.git/*' -printf '%P\0')
fi
files=()
for f in "${all[@]}"; do
    case "$f" in
        scripts/check-no-secrets.sh | tests/data/secret_corpus.json) continue ;;
    esac
    [ -f "$f" ] && files+=("$f")
done
echo "==> Scanning ${#files[@]} files for hardcoded credentials..."
[ "${#files[@]}" -eq 0 ] && {
    echo "OK: no files"
    exit 0
}

fail=0
report() { # $1 rule; stdin: grep -n output (file:line:text) - only file:line is printed
    local hit
    while IFS= read -r hit; do
        [ -z "$hit" ] && continue
        echo "${hit%%:*}:$(printf '%s' "${hit#*:}" | cut -d: -f1): $1"
        fail=1
    done
}
by_ext() { # $@ extensions -> matching files
    local f e
    for f in "${files[@]}"; do
        for e in "$@"; do
            case "$f" in *."$e") printf '%s\0' "$f" ;; esac
        done
    done
}
mapfile -d '' yamls < <(by_ext yaml yml)
mapfile -d '' scripts < <(by_ext sh py conf ini cfg env)
REFS='secretKeyRef|valueFrom|secretRef|\$\{|\$\(|getenv|environ|<[A-Za-z_-]+>|YOUR_|CHANGE_ME|EXAMPLE|example|placeholder|xxxx'
# names, not values: an UPPER_SNAKE name in quotes (env / secret NAME), the chart's Secret names, an audit kind,
# a line a reviewer marked with bandit's noqa S105-S107, the synthetic `omega` marker of the test dataset
NAMES="noqa: S10[5-7]|[:=][[:space:]]*[\"'][A-Z][A-Z0-9_]*[\"']|server-management-(db|api)[\"']|llm-authorization|omega"

if [ "${#yamls[@]}" -gt 0 ]; then
    grep -HinE "(password|token|api[_-]?key|secret[_-]?key)[a-z_-]*[\"']?[[:space:]]*:[[:space:]]*[\"']?[A-Za-z0-9+/=]{12,}" \
        "${yamls[@]}" 2> /dev/null | grep -vE "$REFS" | report yaml-literal || true
    grep -HnE 'kubectl\.kubernetes\.io/last-applied-configuration' "${yamls[@]}" 2> /dev/null |
        report live-dump || true
    grep -HnE 'server:[[:space:]]*(10|192\.168|172\.(1[6-9]|2[0-9]|3[01]))\.[0-9]+\.[0-9]+' "${yamls[@]}" 2> /dev/null |
        report nfs-server-ip || true
    for f in "${yamls[@]}"; do
        if grep -qE '^kind:[[:space:]]*Secret[[:space:]]*$' "$f" && grep -nE '^(data|stringData):' "$f" > /dev/null; then
            grep -HnE '^(data|stringData):' "$f" | report secret-manifest || true
        fi
    done
fi
if [ "${#scripts[@]}" -gt 0 ]; then
    grep -HinE "(pass|passwd|password|auth|token|secret|credential|api[_-]?key)[a-z_]*[[:space:]]*[:=][[:space:]]*[\"'][A-Za-z0-9:/_+=.-]{6,}[\"']" \
        "${scripts[@]}" 2> /dev/null | grep -vE "$REFS" | grep -vE "$NAMES" | report script-literal || true
fi
grep -HnE 'gh[pousr]_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,}|AKIA[0-9A-Z]{16}|-----BEGIN [A-Z ]*PRIVATE KEY-----' \
    "${files[@]}" 2> /dev/null | report token-shape || true

if [ "$fail" -eq 0 ]; then
    echo "OK: no hardcoded credentials"
else
    echo "FAIL: hardcoded credential(s) above (file:line and rule only; move values to a Secret / the secret store)"
fi
exit "$fail"
