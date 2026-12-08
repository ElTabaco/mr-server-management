#!/usr/bin/env bash
# Local PostgreSQL 18 for the test suite, without root, docker or apt (plan 2.0, T02).
#
#   scripts/dev-postgres.sh install   download the PINNED .debs below over HTTPS only, verify each against its
#                                     pinned sha256, dpkg -x into $MSM_PG_ROOT. Idempotent: a second run with a
#                                     complete install of exactly these pins is a no-op.
#   scripts/dev-postgres.sh env       print `export PG_BIN=...` (eval it). Prints NOTHING else: never
#                                     LD_LIBRARY_PATH/PYTHONPATH/MSM_FORBID_LIVE (c3-e1). PG libraries reach
#                                     PG binaries per command only (here and in tests/pgharness.py).
#   scripts/dev-postgres.sh status    installed version, or exit 1
#
# Trust root (B1:r4/a3): the sha256 pins in this file, reviewed in git. No index or Release file is
# trusted at install time, so a mirror, CDN or TLS interceptor cannot substitute packages. curl never
# follows a redirect to anything but https. Updating PostgreSQL = edit the pins deliberately (see
# docs/decisions.md, "dev-postgres pins"); a pin that vanished from the pool fails closed.
#
# MSM_PG_ROOT (default ${XDG_CACHE_HOME:-$HOME/.cache}/msm/pg18) is the extraction root, outside the repo.
set -euo pipefail

PG_MAJOR=18
ROOT="${MSM_PG_ROOT:-${XDG_CACHE_HOME:-$HOME/.cache}/msm/pg$PG_MAJOR}"
PG_BIN_DIR="$ROOT/usr/lib/postgresql/$PG_MAJOR/bin"
MARKER="$ROOT/.installed"
declare -A REPO_URL=(
    [pgdg]="https://apt.postgresql.org/pub/repos/apt"
    [debian]="https://deb.debian.org/debian"
)
# package version repo pool-path sha256
# BEGIN PINS
PINS=(
    "postgresql-18 18.7-1.pgdg13+5 pgdg pool/main/p/postgresql-18/postgresql-18_18.7-1.pgdg13+5_amd64.deb c3c67b3eff04872768ba8f001dfd1c71486ec0f0c77d67afc0fe7943930ce3c7"
    "postgresql-client-18 18.7-1.pgdg13+5 pgdg pool/main/p/postgresql-18/postgresql-client-18_18.7-1.pgdg13+5_amd64.deb 7fe43472fc8eb12f7d3f376fcb2c809f659c3d5722e4d13dd8834066cd6a289b"
    "libpq5 19.0-2.pgdg13+1 pgdg pool/main/p/postgresql-19/libpq5_19.0-2.pgdg13+1_amd64.deb 59bbd0c699f9f08567afbfe080d8db70b386a27562e0f3b47a214e7a39ee40ac"
    "libnuma1 2.0.19-1 debian pool/main/n/numactl/libnuma1_2.0.19-1_amd64.deb e578583f73f8208564e5035b18aa729c441fc7ecb389c666923552e123f4d655"
    "libicu76 76.1-4 debian pool/main/i/icu/libicu76_76.1-4_amd64.deb c1bf762996de9ecba9b9d871e4928a8090f023a3e9e7fa3240b3d90f892a01dc"
    "liburing2 2.9-1 debian pool/main/libu/liburing/liburing2_2.9-1_amd64.deb 4b589c00c7a51172aace2cb2fb3d3ff32daf86c644023126dcfcaa840cc941ea"
)
# END PINS

die() { echo "dev-postgres: $*" >&2; exit 1; }

# Run one PG binary with the extracted libraries; the variable lives only in that child's env.
run_pg() {
    env LD_LIBRARY_PATH="$ROOT/usr/lib/x86_64-linux-gnu:$ROOT/usr/lib/postgresql/$PG_MAJOR/lib" "$@"
}

# The marker content an install of exactly these pins writes: "package version sha256" per line.
expected_marker() {
    local pin pkg ver repo path sha
    for pin in "${PINS[@]}"; do
        read -r pkg ver repo path sha <<< "$pin"
        printf '%s %s %s\n' "$pkg" "$ver" "$sha"
    done
}

installed_ok() {
    [ -f "$MARKER" ] && [ -x "$PG_BIN_DIR/postgres" ] &&
        [ "$(cat "$MARKER")" = "$(expected_marker)" ] &&
        run_pg "$PG_BIN_DIR/postgres" --version 2> /dev/null | grep -qE "\) $PG_MAJOR\.[0-9]+"
}

fetch() { # fetch URL OUT: HTTPS only, also after redirects
    curl --proto =https --proto-redir =https --tlsv1.2 -fsSL -o "$2" "$1"
}

cmd_install() {
    local pin pkg ver repo path sha deb
    if installed_ok; then
        echo "dev-postgres: already installed ($(run_pg "$PG_BIN_DIR/postgres" --version)); nothing to do"
        return 0
    fi
    command -v dpkg > /dev/null || die "dpkg not found"
    mkdir -p "$ROOT/.debs"
    rm -f "$ROOT/.installed.part" "$MARKER"
    for pin in "${PINS[@]}"; do
        read -r pkg ver repo path sha <<< "$pin"
        deb="$ROOT/.debs/$(basename "$path")"
        if [ ! -f "$deb" ] || [ "$(sha256sum "$deb" | cut -d' ' -f1)" != "$sha" ]; then
            fetch "${REPO_URL[$repo]}/$path" "$deb.part" || die "download of pinned $pkg $ver failed"
            mv "$deb.part" "$deb"
        fi
        [ "$(sha256sum "$deb" | cut -d' ' -f1)" = "$sha" ] || { rm -f "$deb"; die "sha256 mismatch for $pkg"; }
        dpkg -x "$deb" "$ROOT"
        printf '%s %s %s\n' "$pkg" "$ver" "$sha" >> "$ROOT/.installed.part"
    done
    run_pg "$PG_BIN_DIR/postgres" --version | grep -qE "\) $PG_MAJOR\.[0-9]+" ||
        die "extracted postgres does not run or is not major $PG_MAJOR"
    mv "$ROOT/.installed.part" "$MARKER"
    echo "dev-postgres: installed $(run_pg "$PG_BIN_DIR/postgres" --version) into $ROOT"
}

cmd_env() {
    installed_ok || die "not installed; run: scripts/dev-postgres.sh install"
    printf 'export PG_BIN=%q\n' "$PG_BIN_DIR"
}

cmd_status() {
    installed_ok || die "not installed under $ROOT (or not the pinned packages)"
    echo "installed: $(run_pg "$PG_BIN_DIR/postgres" --version)"
    echo "packages: $(cut -d' ' -f1,2 "$MARKER" | tr '\n' ' ')"
}

case "${1:-}" in
    install) cmd_install ;;
    env) cmd_env ;;
    status) cmd_status ;;
    *) die "usage: $0 install|env|status" ;;
esac
