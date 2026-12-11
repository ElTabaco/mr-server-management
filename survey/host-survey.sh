#!/bin/sh
# host-survey.sh - read-only host survey of mr-server-management (plan 1.9 Survey; A2, s3; T37).
#
# Run ON the host: `ssh HOST sh -s -- NAME < host-survey.sh`. NAME (optional $1, like adb-survey.sh's HOST) is
# the inventory name every line is labelled with; without it the label is `uname -n`. `uname -n` is always
# reported as os.device_hostname: survey-ingest proves the identity from it and the surveyed addresses
# (P2-D7 B1). Prints msm-survey/3 JSON lines on stdout:
#   {"format":"msm-survey/3","host":H,"at":UTC,"kind":K,"facts":{...}}
# msm-survey/3 (0.2.0, P2-D8): adds the disks (an `lsblk` line, else `disk` lines). msm-survey/2 (0.1.1, P2-D7
# R1): hardware cpu_cores = physical cores, cpu_threads = logical CPUs. survey-ingest refuses msm-survey/1 and
# msm-survey/2 files (no disks; /1: cpu_cores counted logical CPUs).
# interface lines (R5): ip = the first IPv4 address/prefix, addrs = EVERY address/prefix of the interface
# (IPv4 and IPv6, from `ip -o addr show dev IF`), used by survey-ingest as identity proof only.
# P2-D7: os_name is the distro NAME only (version in os_version); hardware cpu_cores = PHYSICAL cores (lscpu
# sockets x cores per socket/cluster, else cpuinfo physical ids x cpu cores), cpu_threads = logical CPUs
# (cpuinfo processor lines, else nproc); cpu = lscpu 'Model name', else cpuinfo 'model name'; product = DMI
# product_name ("<product_version> (<product_name>)" on LENOVO when product_version is a real name), else the
# device-tree model (ARM boards). Storage: one entry per source device, its shortest mount path (bind mounts of
# one filesystem are no separate volumes).
# MSM_SURVEY_ROOT (tests only, unset on a host): prefix of the /proc, /sys and /etc files read.
# kinds: os, hardware, interface (one per interface), storage (one per mounted filesystem), lsblk or disk (see
# disks below), export (one per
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

# JSON array of strings from the lines of $1 ([] for none); each element as js
jl() {
    printf '['
    SEP=""
    printf '%s\n' "$1" | while IFS= read -r ITEM; do
        [ -n "$ITEM" ] || continue
        printf '%s%s' "$SEP" "$(js "$ITEM")"
        SEP=","
    done
    printf ']'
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

ROOT=${MSM_SURVEY_ROOT:-}
DEVICE_HOSTNAME=$(uname -n 2>/dev/null)
HOST=${1:-$DEVICE_HOSTNAME}
AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

emit() {
    printf '{"format":"msm-survey/3","host":%s,"at":%s,"kind":"%s","facts":{%s}}\n' \
        "$(js "$HOST")" "$(js "$AT")" "$1" "$2"
}

# ---------------------------------------------------------------- os
OS_NAME=""
OS_VERSION=""
if [ -r "$ROOT/etc/os-release" ]; then
    OS_NAME=$(sed -n 's/^NAME="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$ROOT/etc/os-release" 2>/dev/null | head -n 1)
    OS_VERSION=$(sed -n 's/^VERSION_ID="\{0,1\}\([^"]*\)"\{0,1\}$/\1/p' "$ROOT/etc/os-release" 2>/dev/null | head -n 1)
fi
KERNEL=$(uname -r 2>/dev/null)
ARCH=$(uname -m 2>/dev/null)
emit os "\"os_name\":$(js "$OS_NAME"),\"os_version\":$(js "$OS_VERSION"),\"kernel\":$(js "$KERNEL"),\"arch\":$(js "$ARCH"),\"device_hostname\":$(js "$DEVICE_HOSTNAME")"

# ---------------------------------------------------------------- hardware
CPU=""
CORES=""
THREADS=""
MEM_MB=""
CPUINFO="$ROOT/proc/cpuinfo"
LSCPU=""
if has lscpu; then
    LSCPU=$(lscpu 2>/dev/null)
fi
# value of the lscpu line "$1: value" (LC_ALL=C labels)
lscpu_field() {
    printf '%s\n' "$LSCPU" | sed -n "s/^$1:[[:space:]]*//p" | head -n 1
}
if [ -n "$LSCPU" ]; then
    CPU=$(lscpu_field 'Model name')
    PER=$(lscpu_field 'Core(s) per socket')
    case "$PER" in
        '' | *[!0-9]*) PER=$(lscpu_field 'Core(s) per cluster') ;;
    esac
    SOCKETS=$(lscpu_field 'Socket(s)')
    case "$SOCKETS" in
        '' | *[!0-9]*) SOCKETS=$(lscpu_field 'Cluster(s)') ;;
    esac
    case "$SOCKETS" in
        '' | *[!0-9]*) SOCKETS=1 ;;
    esac
    case "$PER" in
        '' | *[!0-9]*) ;;
        *) CORES=$((SOCKETS * PER)) ;;
    esac
fi
if [ -r "$CPUINFO" ]; then
    if [ -z "$CPU" ]; then
        CPU=$(sed -n 's/^model name[[:space:]]*:[[:space:]]*//p' "$CPUINFO" 2>/dev/null | head -n 1)
    fi
    THREADS=$(grep -c '^processor' "$CPUINFO" 2>/dev/null)
    if [ -z "$CORES" ]; then
        # x86 without lscpu: distinct physical ids x "cpu cores" (absent on ARM: no value)
        CORES=$(awk -F: '/^physical id/ { gsub(/[[:space:]]/, "", $2); ids[$2] = 1 }
            /^cpu cores/ && per == "" { gsub(/[[:space:]]/, "", $2); per = $2 }
            END { n = 0; for (i in ids) n++; if (n == 0) n = 1; if (per != "") print n * per }' "$CPUINFO" 2>/dev/null)
    fi
fi
case "$THREADS" in
    '' | 0 | *[!0-9]*) THREADS="" ;;
esac
if [ -z "$THREADS" ] && has nproc; then
    THREADS=$(nproc 2>/dev/null)
fi
if [ -r "$ROOT/proc/meminfo" ]; then
    MEM_KB=$(sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\) kB$/\1/p' "$ROOT/proc/meminfo" 2>/dev/null | head -n 1)
    case "$MEM_KB" in
        '' | *[!0-9]*) MEM_MB="" ;;
        *) MEM_MB=$((MEM_KB / 1024)) ;;
    esac
fi
# a DMI product_version that names the machine (not a placeholder or a bare version number)
real_name() {
    case "$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')" in
        '' | none | n/a | invalid | 'not applicable' | 'not specified' | 'to be filled by o.e.m.' | \
            'default string' | 'system version' | type1productconfigid | x.x) return 1 ;;
    esac
    case "$1" in
        *[a-z]*) return 0 ;;
    esac
    return 1
}
DMI="$ROOT/sys/class/dmi/id"
VENDOR=$(readfile "$DMI/sys_vendor")
PRODUCT=$(readfile "$DMI/product_name")
PRODUCT_VERSION=$(readfile "$DMI/product_version")
if [ -n "$PRODUCT" ] && [ "$(printf '%s' "$VENDOR" | tr '[:lower:]' '[:upper:]')" = LENOVO ] && real_name "$PRODUCT_VERSION"; then
    PRODUCT="$PRODUCT_VERSION ($PRODUCT)"
fi
if [ -z "$PRODUCT" ] && [ -r "$ROOT/proc/device-tree/model" ]; then
    PRODUCT=$(tr -d '\000' < "$ROOT/proc/device-tree/model" 2>/dev/null | head -n 1)
fi
emit hardware "\"cpu\":$(js "$CPU"),\"cpu_cores\":$(jn "$CORES"),\"cpu_threads\":$(jn "$THREADS"),\"memory_mb\":$(jn "$MEM_MB"),\"arch\":$(js "$ARCH"),\"vendor\":$(js "$VENDOR"),\"product\":$(js "$PRODUCT")"

# ---------------------------------------------------------------- interfaces
if [ -d /sys/class/net ]; then
    for dev in /sys/class/net/*; do
        [ -e "$dev" ] || continue
        IFNAME=${dev##*/}
        MAC=$(readfile "$dev/address")
        IP=""
        ADDRS=""
        if has ip; then
            ADDRS=$(ip -o addr show dev "$IFNAME" 2>/dev/null | awk '$3 == "inet" || $3 == "inet6" { print $4 }')
            IP=$(ip -o addr show dev "$IFNAME" 2>/dev/null | awk '$3 == "inet" { print $4 }' | head -n 1)
        fi
        emit interface "\"ifname\":$(js "$IFNAME"),\"ip\":$(js "$IP"),\"mac\":$(js "$MAC"),\"addrs\":$(jl "$ADDRS")"
    done
else
    emit interface '"ifname":null,"ip":null,"mac":null'
fi

# ---------------------------------------------------------------- storage
PSEUDO='^(proc|sysfs|devtmpfs|devpts|cgroup2?|securityfs|pstore|bpf|tracefs|debugfs|mqueue|hugetlbfs|autofs|configfs|fusectl|nsfs|tmpfs|ramfs|binfmt_misc)$'
FSLIST=""
if has df; then
    # one entry per source device ($1), its shortest mount path, in the order the devices first appear
    FSLIST=$(df -PT 2>/dev/null | awk -v skip="$PSEUDO" '
        NR != 1 && $2 !~ skip {
            if (!($1 in short)) { order[n++] = $1; short[$1] = $7; entry[$1] = $2 " " $3 " " $7 }
            else if (length($7) < length(short[$1])) { short[$1] = $7; entry[$1] = $2 " " $3 " " $7 }
        }
        END { for (i = 0; i < n; i++) print entry[order[i]] }')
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

# ---------------------------------------------------------------- disks (P2-D8)
# Physical disks. lsblk -J -b -d (no RAM disks / loop devices: -e 1,7) is printed as ONE `lsblk` line: its JSON
# document with the newlines and indentation removed (the layout differs between util-linux versions, values
# stay as lsblk printed them) plus mmc_types (device/type SD or MMC of every mmcblk device). Without lsblk (or
# when it fails) one `disk` line per /sys/block device: size in 512-byte sectors, rotational, removable,
# device/model, the transport from the device path (iscsi, usb, nvme, sata, mmc). survey-ingest multiplies the sizes
# (never shell arithmetic) and drops what is no physical disk (virtual, RAID, optical, network, flash, eMMC
# boot/RPMB areas, synoboot, ZFS volumes, Ceph/DRBD, pmem, null_blk, iSCSI LUNs, removable without a size); the
# sysfs loop skips those names already.
SYSBLOCK="$ROOT/sys/block"
MMC_TYPES=""
for dev in "$SYSBLOCK"/mmcblk*; do
    [ -e "$dev/device/type" ] || continue
    NAME=${dev##*/}
    case "$NAME" in
        *boot* | *rpmb) continue ;;
    esac
    MMC_TYPES="$MMC_TYPES${MMC_TYPES:+,}$(js "$NAME"):$(js "$(readfile "$dev/device/type")")"
done
LSBLK=""
if has lsblk; then
    LSBLK=$(lsblk -J -b -d -e 1,7 -o NAME,TYPE,SIZE,ROTA,RM,TRAN,MODEL 2>/dev/null | sed -e 's/^[[:space:]]*//' | tr -d '\n\r')
fi
# P2-D8 R7: a line survey-ingest cannot read takes the sysfs path instead - longer than its MAX_LINE (16384
# characters; ${#} counts bytes here, LC_ALL=C, never fewer than characters) or with the \xNN escapes of an old
# util-linux (no JSON escape).
LSBLK_LINE=""
case "$LSBLK" in
    *'\x'*) ;;
    '{"blockdevices":'*'}')
        LSBLK_LINE=$(printf '{"format":"msm-survey/3","host":%s,"at":%s,"kind":"lsblk","facts":%s,"mmc_types":{%s}}}' \
            "$(js "$HOST")" "$(js "$AT")" "${LSBLK%\}}" "$MMC_TYPES")
        [ "${#LSBLK_LINE}" -le 16384 ] || LSBLK_LINE=""
        ;;
esac
case "$LSBLK_LINE" in
    ?*)
        printf '%s\n' "$LSBLK_LINE"
        ;;
    *)
        for dev in "$SYSBLOCK"/*; do
            [ -e "$dev" ] || continue
            NAME=${dev##*/}
            case "$NAME" in
                loop* | ram* | zram* | dm-* | md* | sr* | nbd* | mtdblock* | mmcblk*boot* | mmcblk*rpmb | synoboot*) continue ;;
                zd[0-9]* | rbd[0-9]* | drbd[0-9]* | pmem[0-9]* | nullb[0-9]*) continue ;; # R8: ZFS, Ceph, DRBD, pmem, null_blk
            esac
            TRAN=""
            case "$(readlink -f "$dev" 2>/dev/null)" in
                */session[0-9]*/*) TRAN=iscsi ;; # R8: an iSCSI LUN (survey-ingest drops it)
                */usb[0-9]*/*) TRAN=usb ;;
                */nvme/*) TRAN=nvme ;;
                */mmc_host/*) TRAN=mmc ;;
                */ata[0-9]*/*) TRAN=sata ;;
            esac
            MMC_TYPE=""
            case "$NAME" in
                mmcblk*) MMC_TYPE=$(readfile "$dev/device/type") ;;
            esac
            emit disk "\"source\":\"sysfs\",\"name\":$(js "$NAME"),\"size_sectors\":$(jn "$(readfile "$dev/size")"),\"rota\":$(jn "$(readfile "$dev/queue/rotational")"),\"rm\":$(jn "$(readfile "$dev/removable")"),\"tran\":$(js "$TRAN"),\"model\":$(js "$(readfile "$dev/device/model")"),\"mmc_type\":$(js "$MMC_TYPE")"
        done
        ;;
esac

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
