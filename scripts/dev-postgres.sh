#!/usr/bin/env bash
# Local PostgreSQL 18 for the test suite, without root, docker or apt (plan 2.0, T02).
#
#   scripts/dev-postgres.sh install   download PGDG + Debian .debs, verify each against the Packages sha256
#                                     (Packages itself verified against Release), dpkg -x into $MSM_PG_ROOT.
#                                     Idempotent: a second run with a complete install is a no-op.
#   scripts/dev-postgres.sh env       print `export PG_BIN=...` (eval it). Prints NOTHING else: never
#                                     LD_LIBRARY_PATH/PYTHONPATH/MSM_FORBID_LIVE (c3-e1). PG libraries reach
#                                     PG binaries per command only (here and in tests/pgharness.py).
#   scripts/dev-postgres.sh status    installed version, or exit 1
#
# MSM_PG_ROOT (default /opt/data/cache/tools/pg18) is the extraction root; it is outside the repo.
set -euo pipefail

PG_MAJOR=18
ROOT="${MSM_PG_ROOT:-/opt/data/cache/tools/pg18}"
PG_BIN_DIR="$ROOT/usr/lib/postgresql/$PG_MAJOR/bin"
MARKER="$ROOT/.installed"
PGDG_URL="https://apt.postgresql.org/pub/repos/apt"
PGDG_SUITE="trixie-pgdg"
DEBIAN_URL="https://deb.debian.org/debian"
DEBIAN_SUITE="trixie"
PGDG_PKGS=("postgresql-$PG_MAJOR" "postgresql-client-$PG_MAJOR" libpq5)
DEBIAN_PKGS=(libnuma1 libicu76 liburing2)

die() { echo "dev-postgres: $*" >&2; exit 1; }

# Run one PG binary with the extracted libraries; the variable lives only in that child's env.
run_pg() {
    env LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:$ROOT/usr/lib/postgresql/$PG_MAJOR/lib" "$@"
}

installed_ok() {
    [ -f "$MARKER" ] && [ -x "$PG_BIN_DIR/postgres" ] &&
        run_pg "$PG_BIN_DIR/postgres" --version 2> /dev/null | grep -qE "\) $PG_MAJOR\.[0-9]+"
}

# fetch_index BASE SUITE EXT OUT: Packages index of main/binary-amd64, hash-checked against Release.
fetch_index() {
    local base="$1" suite="$2" ext="$3" out="$4" rel want got
    rel="$(curl -fsSL "$base/dists/$suite/Release")"
    want="$(printf '%s\n' "$rel" | awk -v p="main/binary-amd64/Packages.$ext" \
        'length($1) == 64 && $3 == p { print $1 }' | head -n1)"
    [ -n "$want" ] || die "no sha256 for Packages.$ext in $suite Release"
    curl -fsSL -o "$out.$ext" "$base/dists/$suite/main/binary-amd64/Packages.$ext"
    got="$(sha256sum "$out.$ext" | cut -d' ' -f1)"
    [ "$got" = "$want" ] || die "Packages.$ext sha256 mismatch for $suite"
    case "$ext" in
        gz) gzip -dc "$out.$ext" > "$out" ;;
        xz) xz -dc "$out.$ext" > "$out" ;;
        *) die "unknown index compression $ext" ;;
    esac
}

# pkg_record INDEX PKG -> "version filename sha256" of the highest version of PKG.
pkg_record() {
    awk -v want="$2" '
        /^Package: / { pkg = $2; ver = ""; file = ""; sha = "" }
        /^Version: / { ver = $2 }
        /^Filename: / { file = $2 }
        /^SHA256: / { sha = $2 }
        /^$/ { if (pkg == want && ver != "") print ver, file, sha; pkg = "" }
        END { if (pkg == want && ver != "") print ver, file, sha }
    ' "$1" | sort -V -k1,1 | tail -n1
}

# install_from BASE INDEX PKG...: download, verify and extract each package.
install_from() {
    local base="$1" index="$2" pkg rec ver file sha deb got
    shift 2
    for pkg in "$@"; do
        rec="$(pkg_record "$index" "$pkg")"
        [ -n "$rec" ] || die "package $pkg not found in index"
        read -r ver file sha <<< "$rec"
        deb="$ROOT/.debs/$(basename "$file")"
        if [ ! -f "$deb" ] || [ "$(sha256sum "$deb" | cut -d' ' -f1)" != "$sha" ]; then
            curl -fsSL -o "$deb.part" "$base/$file"
            mv "$deb.part" "$deb"
        fi
        got="$(sha256sum "$deb" | cut -d' ' -f1)"
        [ "$got" = "$sha" ] || { rm -f "$deb"; die "sha256 mismatch for $pkg"; }
        dpkg -x "$deb" "$ROOT"
        printf '%s %s %s\n' "$pkg" "$ver" "$sha" >> "$ROOT/.installed.part"
    done
}

cmd_install() {
    if installed_ok; then
        echo "dev-postgres: already installed ($(run_pg "$PG_BIN_DIR/postgres" --version)); nothing to do"
        return 0
    fi
    command -v dpkg > /dev/null || die "dpkg not found"
    mkdir -p "$ROOT/.debs" "$ROOT/.index"
    rm -f "$ROOT/.installed.part"
    fetch_index "$PGDG_URL" "$PGDG_SUITE" gz "$ROOT/.index/pgdg"
    fetch_index "$DEBIAN_URL" "$DEBIAN_SUITE" xz "$ROOT/.index/debian"
    install_from "$PGDG_URL" "$ROOT/.index/pgdg" "${PGDG_PKGS[@]}"
    install_from "$DEBIAN_URL" "$ROOT/.index/debian" "${DEBIAN_PKGS[@]}"
    run_pg "$PG_BIN_DIR/postgres" --version | grep -qE "\) $PG_MAJOR\.[0-9]+" ||
        die "extracted postgres does not run or is not major $PG_MAJOR"
    mv "$ROOT/.installed.part" "$MARKER"
    rm -rf "$ROOT/.index"
    echo "dev-postgres: installed $(run_pg "$PG_BIN_DIR/postgres" --version) into $ROOT"
}

cmd_env() {
    installed_ok || die "not installed; run: scripts/dev-postgres.sh install"
    printf 'export PG_BIN=%q\n' "$PG_BIN_DIR"
}

cmd_status() {
    installed_ok || die "not installed under $ROOT"
    echo "installed: $(run_pg "$PG_BIN_DIR/postgres" --version)"
    echo "packages: $(cut -d' ' -f1,2 "$MARKER" | tr '\n' ' ')"
}

case "${1:-}" in
    install) cmd_install ;;
    env) cmd_env ;;
    status) cmd_status ;;
    *) die "usage: $0 install|env|status" ;;
esac
