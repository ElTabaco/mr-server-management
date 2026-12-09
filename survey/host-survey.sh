#!/bin/sh
# host-survey.sh - read-only host survey of mr-server-management (plan 1.9 Survey; A2, s3; T37).
#
# Run ON the host, e.g. `ssh HOST sh -s < host-survey.sh`. Prints msm-survey/1 JSON lines on stdout:
#   {"format":"msm-survey/1","host":H,"at":UTC,"kind":K,"facts":{...}}
# kinds: os, hardware, interface (one per interface), storage (one per mounted filesystem), export (one per
# /etc/exports line, when readable), service (running systemd services), listen (TCP listeners, no process
# names), container (names, when podman/docker answer without privileges; podman only where the caller's
# container storage exists already - B15:s1. Accepted (B17:n3): where it exists, `podman ps` may still
# recreate this user's runtime state (pause process, files under the runtime dir) after a reboot - podman
# is already in use by this user there; a storage path set only in storage.conf is not seen and podman is
# then skipped). A missing tool or an unreadable
# file gives null facts; the script never fails because of one.
# READ-ONLY: stdout only, no sudo, no installs, no state changes, no files written (stderr of every probe goes
# to /dev/null). tests/test_survey_scripts.py enforces this rule statically and by a run.

LC_ALL=C
export LC_ALL

has() {
    command -v "$1" >/dev/null 2>&1
}

# JSON string (control characters dropped, backslash and quote escaped) or null for an empty value
js() {
    if [ -z "$1" ]; then
        printf 'null'
        return
    fi
    printf '"%s"' "$(printf '%s' "$1" | tr -d '\000-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

# JSON integer or null
jn() {
    case "$1" in
        '' | *[!0-9]*) printf 'null' ;;
        *) printf '%s' "$1" ;;
    esac
}

readfile() {
    if [ -r "$1" ]; then
        head -n 1 "$1" 2>/dev/null
    fi
}

HOST=$(uname -n 2>/dev/null)
AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

emit() {
    printf '{"format":"msm-survey/1","host":%s,"at":%s,"kind":"%s","facts":{%s}}\n' \
        "$(js "$HOST")" "$(js "$AT")" "$1" "$2"
}

# ---------------------------------------------------------------- os
OS_NAME=""
OS_VERSION=""
if [ -r /etc/os-release ]; then
    OS_NAME=$(sed -n 's/^NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null | head -n 1)
    OS_VERSION=$(sed -n 's/^VERSION_ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' /etc/os-release 2>/dev/null | head -n 1)
fi
KERNEL=$(uname -r 2>/dev/null)
ARCH=$(uname -m 2>/dev/null)
emit os "\"os_name\":$(js "$OS_NAME"),\"os_version\":$(js "$OS_VERSION"),\"kernel\":$(js "$KERNEL"),\"arch\":$(js "$ARCH")"

# ---------------------------------------------------------------- hardware
CPU=""
CORES=""
MEM_MB=""
if [ -r /proc/cpuinfo ]; then
    CPU=$(sed -n 's/^model name[[:space:]]*:[[:space:]]*//p' /proc/cpuinfo 2>/dev/null | head -n 1)
    CORES=$(grep -c '^processor' /proc/cpuinfo 2>/dev/null)
fi
if [ -z "$CORES" ] && has nproc; then
    CORES=$(nproc 2>/dev/null)
fi
if [ -r /proc/meminfo ]; then
    MEM_KB=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\) kB$/\1/p' /proc/meminfo 2>/dev/null | head -n 1)
    case "$MEM_KB" in
        '' | *[!0-9]*) MEM_MB="" ;;
        *) MEM_MB=$((MEM_KB / 1024)) ;;
    esac
fi
VENDOR=$(readfile /sys/class/dmi/id/sys_vendor)
PRODUCT=$(readfile /sys/class/dmi/id/product_name)
emit hardware "\"cpu\":$(js "$CPU"),\"cpu_cores\":$(jn "$CORES"),\"memory_mb\":$(jn "$MEM_MB"),\"arch\":$(js "$ARCH"),\"vendor\":$(js "$VENDOR"),\"product\":$(js "$PRODUCT")"

# ---------------------------------------------------------------- interfaces
if [ -d /sys/class/net ]; then
    for dev in /sys/class/net/*; do
        [ -e "$dev" ] || continue
        IFNAME=${dev##*/}
        MAC=$(readfile "$dev/address")
        IP=""
        if has ip; then
            IP=$(ip -o -4 addr show dev "$IFNAME" 2>/dev/null | awk '{ print $4 }' | head -n 1)
        fi
        emit interface "\"ifname\":$(js "$IFNAME"),\"ip\":$(js "$IP"),\"mac\":$(js "$MAC")"
    done
else
    emit interface '"ifname":null,"ip":null,"mac":null'
fi

# ---------------------------------------------------------------- storage
PSEUDO='^(proc|sysfs|devtmpfs|devpts|cgroup2?|securityfs|pstore|bpf|tracefs|debugfs|mqueue|hugetlbfs|autofs|configfs|fusectl|nsfs|tmpfs|ramfs|binfmt_misc)$'
FSLIST=""
if has df; then
    FSLIST=$(df -PT 2>/dev/null | awk -v skip="$PSEUDO" 'NR != 1 && $2 !~ skip { print $2, $3, $7 }')
fi
if [ -n "$FSLIST" ]; then
    # size_mb is a positive integer or null (the ingest refuses 0): KiB rounded UP to whole MiB, so a real
    # filesystem below 1 MiB (e.g. efivarfs) is 1, never 0; a filesystem reporting size 0 has no size (null).
    printf '%s\n' "$FSLIST" | while read -r FS SIZE_KB MOUNT; do
        SIZE_MB=""
        case "$SIZE_KB" in
            '' | *[!0-9]*) ;;
            *) [ "$SIZE_KB" -gt 0 ] && SIZE_MB=$(((SIZE_KB + 1023) / 1024)) ;;
        esac
        emit storage "\"mount\":$(js "$MOUNT"),\"fs\":$(js "$FS"),\"size_mb\":$(jn "$SIZE_MB")"
    done
else
    emit storage '"mount":null,"fs":null,"size_mb":null'
fi

# ---------------------------------------------------------------- exports
if [ -r /etc/exports ]; then
    sed -e 's/#.*$//' /etc/exports 2>/dev/null | while read -r EPATH ERULE; do
        [ -n "$EPATH" ] || continue
        emit export "\"path\":$(js "$EPATH"),\"rule\":$(js "$ERULE")"
    done
fi

# ---------------------------------------------------------------- services
SERVICES=""
if has systemctl; then
    SERVICES=$(systemctl list-units --type=service --state=running --no-legend --plain --no-pager 2>/dev/null | awk '{ print $1 }')
fi
if [ -n "$SERVICES" ]; then
    printf '%s\n' "$SERVICES" | while read -r NAME; do
        [ -n "$NAME" ] && emit service "\"name\":$(js "$NAME")"
    done
else
    emit service '"name":null'
fi

# ---------------------------------------------------------------- listeners (no process names)
LISTEN=""
if has ss; then
    LISTEN=$(ss -ltnH 2>/dev/null | awk '{ print $4 }')
fi
if [ -n "$LISTEN" ]; then
    printf '%s\n' "$LISTEN" | while read -r ADDR; do
        PORT=${ADDR##*:}
        emit listen "\"proto\":\"tcp\",\"address\":$(js "${ADDR%:*}"),\"port\":$(jn "$PORT")"
    done
else
    emit listen '"proto":null,"address":null,"port":null'
fi

# ---------------------------------------------------------------- containers (names only, when permitted)
# B15:s1: every rootless podman command initialises the caller's storage, database and a pause process, so
# podman runs only where its storage already exists for this user (test -d only, nothing is created).
podman_ready() {
    if [ "$(id -u 2>/dev/null)" = "0" ]; then
        [ -d /var/lib/containers/storage ]
    else
        [ -d "${XDG_DATA_HOME:-$HOME/.local/share}/containers/storage" ]
    fi
}
for TOOL in podman docker; do
    if [ "$TOOL" = podman ] && ! podman_ready; then
        continue
    fi
    if has "$TOOL"; then
        "$TOOL" ps --format '{{.Names}}' 2>/dev/null | while read -r NAME; do
            [ -n "$NAME" ] && emit container "\"engine\":$(js "$TOOL"),\"name\":$(js "$NAME")"
        done
    fi
done
exit 0
