#!/usr/bin/env bash
# image-layout-smoke.sh WORKDIR - the API image's /app layout without a container daemon (plan 1.17, T42A).
#
# Builds WORKDIR/app from docker/app-modules.txt exactly as the Dockerfile's COPY lines do (src/<pkg> ->
# app/<pkg>), makes it read-only and runs everything with `python -I` from that tree only (no PYTHONPATH, no
# user site, no cwd on sys.path; the third-party packages come from the interpreter's own site-packages, like
# /opt/venv in the image):
#   1. every msm_api module imports, and msm_api / msm_inventory resolve inside WORKDIR/app;
#   2. `msm_api.migrate` against the given (fresh) database;
#   3. uvicorn serving msm_api.main.create_app on 127.0.0.1:<free port>; the synthetic dataset is seeded through
#      POST /v1/import/initial; /livez, /docs, /v1/export and /v1/llm-registry must answer 200.
# Prints `image-layout-smoke: PASS`, or `image-layout-smoke: FAIL <step>` and exits 1.
#
# Env: MSM_DB_HOST, MSM_DB_ADMIN_USER (required); MSM_DB_PORT (5432), MSM_DB_NAME (msm),
# MSM_DB_ADMIN_PASSWORD or PGPASSFILE (optional, as the migrate entrypoint takes them); MSM_SMOKE_PYTHON
# (python3: an interpreter with requirements/api.lock installed); MSM_SMOKE_LIST (docker/app-modules.txt);
# MSM_SMOKE_SNAPSHOT (tests/fixtures/synthetic/expected_snapshot.json). The app role password and both API
# tokens are generated per run and never printed. Nothing outside WORKDIR is written.
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
WORK="${1:?usage: image-layout-smoke.sh WORKDIR}"
PY="${MSM_SMOKE_PYTHON:-python3}"
LIST="${MSM_SMOKE_LIST:-$ROOT/docker/app-modules.txt}"
SNAPSHOT="${MSM_SMOKE_SNAPSHOT:-$ROOT/tests/fixtures/synthetic/expected_snapshot.json}"
: "${MSM_DB_HOST:?MSM_DB_HOST must be set}" "${MSM_DB_ADMIN_USER:?MSM_DB_ADMIN_USER must be set}"
APP="$WORK/app"
SERVER_PID=""

fail() {
    echo "image-layout-smoke: FAIL $*"
    exit 1
}

cleanup() {
    if [ -n "$SERVER_PID" ]; then
        kill "$SERVER_PID" 2>/dev/null || true
        wait "$SERVER_PID" 2>/dev/null || true
    fi
    [ -d "$APP" ] && chmod -R u+w "$APP"
    return 0
}
trap cleanup EXIT

[ -d "$WORK" ] || fail "WORKDIR is not a directory"
[ ! -e "$APP" ] || fail "WORKDIR/app exists already"

# ---------------------------------------------------------------- 1. the app tree, from the list only
mkdir "$APP"
while IFS= read -r line || [ -n "$line" ]; do
    entry="${line%%#*}"
    entry="${entry//[[:space:]]/}"
    [ -n "$entry" ] || continue
    case "$entry" in
        /* | *..*) fail "list entry must be a relative repo path" ;;
    esac
    rel="${entry#src/}"
    if [ "${entry%/}" != "$entry" ]; then
        [ -d "$ROOT/$entry" ] || fail "listed directory missing: $entry"
        mkdir -p "$APP/$rel"
        cp -R "$ROOT/$entry." "$APP/$rel"
    else
        [ -f "$ROOT/$entry" ] || fail "listed file missing: $entry"
        mkdir -p "$(dirname "$APP/$rel")"
        cp "$ROOT/$entry" "$APP/$rel"
    fi
done < "$LIST"
find "$APP" -name __pycache__ -prune -exec rm -rf {} +
chmod -R a-w "$APP"
cd "$APP" # read-only cwd, as the image's read-only rootfs

# python -I from the app tree: sys.argv[1] = the tree, sys.argv[2] = the code
pyapp() {
    "$PY" -I -B -c 'import sys; sys.path.insert(0, sys.argv[1]); exec(sys.argv[2])' "$APP" "$@"
}

pyapp '
import importlib, os, pkgutil, sys
import msm_api, msm_inventory
app = os.path.realpath(sys.argv[1]) + os.sep
for mod in (msm_api, msm_inventory):
    assert os.path.realpath(mod.__file__).startswith(app), mod.__name__
for info in pkgutil.walk_packages(msm_api.__path__, "msm_api."):
    importlib.import_module(info.name)
for name, mod in list(sys.modules.items()):
    if name.split(".")[0] in ("msm_api", "msm_inventory"):
        assert os.path.realpath(mod.__file__).startswith(app), name
' || fail "import (a module of the closure is not in the list)"
echo "app tree: every msm_api module imports from the app tree only"

# ---------------------------------------------------------------- 2. migrate
APP_PW="$(pyapp 'import secrets; print(secrets.token_hex(24))')"
RW="$(pyapp 'import secrets; print(secrets.token_hex(24))')"
RO="$(pyapp 'import secrets; print(secrets.token_hex(24))')"
MSM_MIGRATIONS_DIR="$APP/migrations" MSM_DB_APP_PASSWORD="$APP_PW" MSM_MIGRATE_WAIT_SECONDS=30 \
    pyapp 'import runpy; runpy.run_module("msm_api.migrate", run_name="__main__", alter_sys=True)' \
    || fail "migrate"
echo "migrate: ok"

# ---------------------------------------------------------------- 3. uvicorn from the tree
PORT="$(pyapp 'import socket; s = socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')"
env -u MSM_DB_ADMIN_PASSWORD MSM_DB_APP_PASSWORD="$APP_PW" MSM_API_RW_TOKEN="$RW" MSM_API_RO_TOKEN="$RO" \
    "$PY" -I -B -c '
import sys
sys.path.insert(0, sys.argv[1])
import uvicorn
from msm_api import config, main
uvicorn.run(main.create_app(config.load()), host="127.0.0.1", port=int(sys.argv[2]), log_level="warning")
' "$APP" "$PORT" &
SERVER_PID=$!

MSM_SMOKE_RW="$RW" MSM_SMOKE_RO="$RO" pyapp '
import json, os, sys, time, urllib.error, urllib.request
base = "http://127.0.0.1:" + sys.argv[3]

def call(path, token=None, body=None):
    req = urllib.request.Request(base + path, data=body, method="POST" if body else "GET")
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if body:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        return exc.code, b""

for _ in range(150):
    try:
        if call("/livez")[0] == 200:
            break
    except OSError:
        pass
    time.sleep(0.2)
else:
    sys.exit("the API did not start")
with open(sys.argv[4], "rb") as fh:
    status, _ = call("/v1/import/initial", os.environ["MSM_SMOKE_RW"], fh.read())
print("seed:", status)
ok = status == 200
ro = os.environ["MSM_SMOKE_RO"]
for path, token in (("/livez", None), ("/docs", None), ("/v1/export", ro), ("/v1/llm-registry", ro)):
    status, data = call(path, token)
    print("GET", path, status)
    ok = ok and status == 200
    if path == "/v1/export" and status == 200:
        ok = ok and len(json.loads(data)["hosts"]) > 0
sys.exit(0 if ok else 1)
' "$PORT" "$SNAPSHOT" || fail "API answers"
echo "image-layout-smoke: PASS"
