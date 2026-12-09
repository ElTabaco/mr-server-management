#!/usr/bin/env bash
# image-version.sh - the image version and tags of the checked-out commit (plan 1.13, a5, D9; T42B).
#
# Run in the repository (image.yml: `scripts/image-version.sh >> "$GITHUB_OUTPUT"`). Prints three lines:
#   version=<v>   tags=<image>:<t>[,<image>:<t>]   push=true|false
# Rules:
#   - a release is HEAD carrying exactly one tag vX.Y.Z (no leading zeros, nothing after Z) -> version X.Y.Z,
#     push=true - ONLY after the registry answered 404 for <image>:X.Y.Z: a released version is never
#     overwritten, and any other answer (200, 401, 5xx, no answer) refuses (fail closed);
#   - GITHUB_REF_TYPE=tag (a tag push) must name such a release tag on HEAD, else refused;
#   - an untagged commit on main (GITHUB_REF_NAME, else the checked-out branch) -> main-<sha> and sha-<sha>,
#     push=true; any other ref (pull request, feature branch) -> sha-<sha>, push=false (build only);
#   - a dirty tree (modified, staged or untracked files) is refused; there is never `latest`.
# Exit 0 ok, 1 refused, 2 not a git work tree. Messages go to stderr; the credential and the pull token are never
# printed and never in any process's argv (curl reads them from --config on stdin).
# Env: MSM_IMAGE (ghcr.io/eltabaco/mr-server-management-api), MSM_REGISTRY_URL (https://ghcr.io),
# MSM_REGISTRY_USER + MSM_REGISTRY_TOKEN (optional; GHCR refuses an ANONYMOUS pull token (403) for a private
# or not yet existing package - checked against ghcr.io - so the first release needs them; image.yml passes
# GITHUB_TOKEN with `packages: read`).
set -euo pipefail

IMAGE="${MSM_IMAGE:-ghcr.io/eltabaco/mr-server-management-api}"
REGISTRY_URL="${MSM_REGISTRY_URL:-https://ghcr.io}"
REPO_PATH="${IMAGE#*/}"
RELEASE_RE='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$'

say() { echo "image-version: $*" >&2; }
refuse() {
    say "$*"
    exit 1
}

git rev-parse --is-inside-work-tree > /dev/null 2>&1 || {
    say "not a git work tree"
    exit 2
}
if [ -n "$(git status --porcelain --untracked-files=normal)" ]; then
    refuse "dirty tree (modified, staged or untracked files): a dirty tree is never versioned"
fi
SHA="$(git rev-parse --short=12 HEAD)"

releases=()
while IFS= read -r tag; do
    if [[ "$tag" =~ $RELEASE_RE ]]; then
        releases+=("$tag")
    fi
done < <(git tag --points-at HEAD)

# B18:v2: the credential goes into a curl config line between double quotes - a double quote, a backslash or a
# line break would end that line and could add curl options; the registry must be https (the credential is never
# sent in clear text) except the loopback test registry.
no_config_breakers() { # $1 name, $2 value
    case "$2" in
        *'"'* | *\\* | *$'\n'* | *$'\r'*) refuse "$1 contains a double quote, backslash or line break: refused" ;;
    esac
}
check_registry_url() {
    case "$REGISTRY_URL" in
        https://*) ;;
        http://127.0.0.1 | http://127.0.0.1:* | http://localhost | http://localhost:*) ;;
        *) refuse "MSM_REGISTRY_URL must be https:// (plain http only for 127.0.0.1 / localhost)" ;;
    esac
    case "${REGISTRY_URL#*://}" in
        */* | *'@'*) refuse "MSM_REGISTRY_URL must be scheme://host[:port] (https)" ;;
    esac
}

registry_credential() {
    if [ -n "${MSM_REGISTRY_TOKEN:-}" ]; then
        printf 'user = "%s:%s"\n' "${MSM_REGISTRY_USER:-token}" "$MSM_REGISTRY_TOKEN"
    fi
}

# 404 from the registry = the version is new; everything else refuses
registry_says_new() {
    local version="$1" token code
    check_registry_url
    no_config_breakers MSM_REGISTRY_USER "${MSM_REGISTRY_USER:-}"
    no_config_breakers MSM_REGISTRY_TOKEN "${MSM_REGISTRY_TOKEN:-}"
    # the credential and the pull token reach curl on stdin (--config -), never in argv or output (B18:v1)
    token="$(registry_credential | curl -fsS --max-time 20 --config - \
        "$REGISTRY_URL/token?scope=repository:$REPO_PATH:pull&service=${REGISTRY_URL#*://}" 2> /dev/null |
        sed -n 's/.*"token"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p')" || token=""
    [ -n "$token" ] || refuse "no pull token from the registry: cannot prove $version is new (a private or not yet" \
        "existing package needs MSM_REGISTRY_USER + MSM_REGISTRY_TOKEN, e.g. GITHUB_TOKEN with packages: read)"
    case "$token" in
        *[!A-Za-z0-9._~+/=-]*) refuse "the registry's pull token has unexpected characters: refused" ;;
    esac
    code="$(printf 'header = "Authorization: Bearer %s"\n' "$token" | curl -sS -o /dev/null -w '%{http_code}' \
        --max-time 20 -I --config - \
        -H "Accept: application/vnd.oci.image.index.v1+json" \
        -H "Accept: application/vnd.oci.image.manifest.v1+json" \
        -H "Accept: application/vnd.docker.distribution.manifest.list.v2+json" \
        -H "Accept: application/vnd.docker.distribution.manifest.v2+json" \
        "$REGISTRY_URL/v2/$REPO_PATH/manifests/$version" 2> /dev/null)" || code="000"
    case "$code" in
        404) return 0 ;;
        200) refuse "$IMAGE:$version exists already: a released version is never overwritten" ;;
        *) refuse "registry answered $code for $IMAGE:$version: cannot prove it is new" ;;
    esac
}

release=""
if [ "${GITHUB_REF_TYPE:-}" = "tag" ]; then
    name="${GITHUB_REF_NAME:-}"
    [[ "$name" =~ $RELEASE_RE ]] || refuse "the pushed tag is not a release tag vX.Y.Z"
    printf '%s\n' "${releases[@]}" | grep -qxF -- "$name" || refuse "the pushed tag is not on HEAD"
    release="$name"
elif [ -z "${GITHUB_REF_TYPE:-}" ] && [ "${#releases[@]}" -gt 0 ]; then
    [ "${#releases[@]}" -eq 1 ] || refuse "HEAD carries ${#releases[@]} release tags; exactly one is allowed"
    release="${releases[0]}"
fi
if [ -n "$release" ] && [ "${GITHUB_REF_TYPE:-}" = "tag" ] && [ "${#releases[@]}" -ne 1 ]; then
    refuse "HEAD carries ${#releases[@]} release tags; exactly one is allowed"
fi

if [ -n "$release" ]; then
    version="${release#v}"
    registry_says_new "$version"
    echo "version=$version"
    echo "tags=$IMAGE:$version"
    echo "push=true"
    exit 0
fi

if [ "${GITHUB_REF_TYPE:-}" = "branch" ]; then
    branch="${GITHUB_REF_NAME:-}"
else
    branch="$(git symbolic-ref --short -q HEAD || true)"
fi
if [ "$branch" = "main" ]; then
    echo "version=main-$SHA"
    echo "tags=$IMAGE:main-$SHA,$IMAGE:sha-$SHA"
    echo "push=true"
else
    echo "version=sha-$SHA"
    echo "tags=$IMAGE:sha-$SHA"
    echo "push=false"
fi
