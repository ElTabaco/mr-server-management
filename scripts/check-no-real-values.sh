#!/usr/bin/env bash
# CI guard: fail if real home-lab values appear in tracked files (plan 1.11). The repository is public;
# real IPs, CIDRs, MACs, host names, NAS names/exports and secret names live only in the external values
# file and in the local generated files. Docs and tests use placeholders (192.168.x.x, <node-a-ip>,
# nasName.local) and the synthetic dataset (192.0.2.0/24, 198.51.100.0/24, MAC 00:00:5e:00:53:xx and the
# all-zero loopback MAC and the broadcast MAC ff:ff:ff:ff:ff:ff (no device's address),
# mr-<greek>-server|device|nas, MR_<GREEK>_SUDO_PASSWORD). NFS export directories below /srv/nfs* (B18-D1) are
# never public: the deploy-time values file outside the repository carries them.
#
# Usage: scripts/check-no-real-values.sh [repo-root]
# Owner-specific names are NOT listed here (that would publish them); the local leak guard
# (scripts/leak-guard.py, denylist outside the repo) covers them at commit time. This file is excluded.
set -euo pipefail

ROOT="$(cd "${1:-$(dirname "${BASH_SOURCE[0]}")/..}" && pwd)"
SELF="scripts/check-no-real-values.sh"
GREEK='(alpha|beta|gamma|delta|epsilon|zeta|eta|omega)'

# Parallel arrays: rule name, pattern (ERE, case-insensitive), allow pattern ('' = none). An allow pattern
# is ANCHORED like its rule (B1:r8): group 1 is the leading boundary, the LAST group the trailing one; each
# allowed value is replaced by `\1__ok__\N` (N = ALLOW_LAST) until none is left, then the line is re-checked.
NAMES=(rfc1918-10 rfc1918-172 rfc1918-192 cgnat link-local ipv6-ula mac mdns-name secret-name host-name nfs-export)
PATTERNS=(
    '(^|[^0-9.])10\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
    '(^|[^0-9.])172\.(1[6-9]|2[0-9]|3[01])\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
    '(^|[^0-9.])192\.168\.[0-9]'
    '(^|[^0-9.])100\.(6[4-9]|[7-9][0-9]|1[01][0-9]|12[0-7])\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
    '(^|[^0-9.])169\.254\.[0-9]{1,3}\.[0-9]{1,3}([^0-9]|$)'
    '(^|[^0-9a-z:])f[cd][0-9a-f]{2}:[0-9a-f]{0,4}:'
    '(^|[^0-9a-f:])([0-9a-f]{2}:){5}[0-9a-f]{2}([^0-9a-f:]|$)'
    '(^|[^a-z0-9_.-])[a-z0-9-]+(\.[a-z0-9-]+)*\.local([^a-z0-9_-]|$)'
    '(^|[^a-z0-9_])[a-z0-9][a-z0-9_]*_(ssh|sudo)_password([^a-z0-9_]|$)'
    '(^|[^a-z0-9-])mr-[a-z0-9]+-(server|device|nas)([^a-z0-9-]|$)'
    '(^|[^a-z0-9_.-])/[s]rv/nfs[0-9]*(/|[^a-z0-9_-]|$)'
)
ALLOWS=(
    ''
    ''
    ''
    ''
    ''
    ''
    '(^|[^0-9a-f:])(00:00:5e:00:53:[0-9a-f]{2}|00:00:00:00:00:00|ff:ff:ff:ff:ff:ff)([^0-9a-f:]|$)'
    '(^|[^a-z0-9_.-])(nasname|threading)\.local([^a-z0-9_-]|$)'
    '(^|[^a-z0-9_])(mr_'"$GREEK"'|example)_([a-z0-9_]*_)?(ssh|sudo)_password([^a-z0-9_]|$)'
    '(^|[^a-z0-9-])mr-'"$GREEK"'-(server|device|nas)([^a-z0-9-]|$)'
    ''
)
ALLOW_LAST=(0 0 0 0 0 0 3 3 6 4 0)

cd "$ROOT"
if git rev-parse --is-inside-work-tree > /dev/null 2>&1; then
    mapfile -d '' files < <(git ls-files -z)
else
    mapfile -d '' files < <(find . -type f -not -path './.git/*' -printf '%P\0')
fi

scan=()
for f in "${files[@]}"; do
    [ "$f" = "$SELF" ] && continue
    [ -f "$f" ] && scan+=("$f")
done

echo "==> Scanning ${#scan[@]} tracked files for real home-lab values..."
fail=0
[ "${#scan[@]}" -eq 0 ] && { echo "OK: no files"; exit 0; }
for i in "${!NAMES[@]}"; do
    name="${NAMES[$i]}"
    pattern="${PATTERNS[$i]}"
    allow="${ALLOWS[$i]}"
    # file:line:text of every candidate line, then drop matches that are entirely allowed values.
    while IFS= read -r hit; do
        [ -z "$hit" ] && continue
        loc="${hit%%:*}"
        tmp="${hit#*:}"
        loc="$loc:${tmp%%:*}"
        text="${tmp#*:}"
        if [ -n "$allow" ]; then
            stripped="$(printf '%s\n' "$text" | sed -E ":a; s/$allow/\\1__ok__\\${ALLOW_LAST[$i]}/I; ta")"
            printf '%s\n' "$stripped" | grep -qiE -e "$pattern" || continue
        fi
        echo "$loc: $name"
        fail=1
    done < <(grep -nIiE -e "$pattern" -- "${scan[@]}" /dev/null || true)
done

if [ "$fail" -ne 0 ]; then
    echo "FAIL: real home-lab values in tracked files (move them to the external values file)"
    exit 1
fi
echo "OK: no real home-lab values in tracked files"
