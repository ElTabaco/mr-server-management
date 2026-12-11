#!/bin/sh
# adb-survey.sh SERIAL [HOST] - read-only survey of an ADB-only device (plan 1.9 Survey; A2, s3; T37).
#
# Prints msm-survey/3 JSON lines on stdout (kinds os, hardware, storage, disk, interface); HOST defaults to the
# SERIAL. msm-survey/3 (0.2.0, P2-D8): storage of /data, /system, /cache and the eMMC as a disk line.
# msm-survey/2 (0.1.1, P2-D7 R1): hardware carries cpu_threads (logical CPUs, /proc/cpuinfo processor lines);
# cpu_cores (physical cores) is not reported - ARM cpuinfo does not tell cores from threads.
# os.device_hostname (P2-D7 R6, the identity proof of survey-ingest): getprop net.hostname (the DHCP host name
# the device sends; older Android and many TV builds), else `settings get global device_name` (the device name
# newer Android sends instead; Android prints `null` for unset); survey-ingest compares it case-insensitively
# with a stored device_hostname, so store the form this script reports.
# Uses adb only for `get-state` and `shell getprop|cat|uname|ip|df|settings get` - nothing is installed, pushed,
# set or rebooted, and no file is written here or on the device. Exit 2: usage / adb missing; 3: device not
# ready.
# tests/test_survey_scripts.py enforces the rule statically and runs this script against a fake adb.

LC_ALL=C
export LC_ALL

if [ $# -lt 1 ] || [ -z "$1" ]; then
    echo "usage: adb-survey.sh SERIAL [HOST]" >&2
    exit 2
fi
SERIAL=$1
HOST=${2:-$1}

if ! command -v adb >/dev/null 2>&1; then
    echo "adb-survey: adb not found on PATH" >&2
    exit 2
fi
STATE=$(adb -s "$SERIAL" get-state 2>/dev/null)
if [ "$STATE" != "device" ]; then
    echo "adb-survey: the device is not ready (state: ${STATE:-unknown})" >&2
    exit 3
fi

js() {
    if [ -z "$1" ]; then
        printf 'null'
        return
    fi
    printf '"%s"' "$(printf '%s' "$1" | tr -d '\000-\037' | sed -e 's/\\/\\\\/g' -e 's/"/\\"/g')"
}

jn() {
    case "$1" in
        '' | *[!0-9]*) printf 'null' ;;
        *) printf '%s' "$1" ;;
    esac
}

prop() {
    adb -s "$SERIAL" shell getprop "$1" 2>/dev/null | tr -d '\r' | head -n 1
}

AT=$(date -u +%Y-%m-%dT%H:%M:%SZ)

emit() {
    printf '{"format":"msm-survey/3","host":%s,"at":%s,"kind":"%s","facts":{%s}}\n' \
        "$(js "$HOST")" "$(js "$AT")" "$1" "$2"
}

VERSION=$(prop ro.build.version.release)
SDK=$(prop ro.build.version.sdk)
KERNEL=$(adb -s "$SERIAL" shell uname -r 2>/dev/null | tr -d '\r' | head -n 1)
ARCH=$(adb -s "$SERIAL" shell uname -m 2>/dev/null | tr -d '\r' | head -n 1)
DEVICE_HOSTNAME=$(prop net.hostname)
if [ -z "$DEVICE_HOSTNAME" ]; then
    DEVICE_HOSTNAME=$(adb -s "$SERIAL" shell settings get global device_name 2>/dev/null | tr -d '\r' | head -n 1)
    [ "$DEVICE_HOSTNAME" = null ] && DEVICE_HOSTNAME=""
fi
emit os "\"os_name\":\"Android\",\"os_version\":$(js "$VERSION"),\"sdk\":$(jn "$SDK"),\"kernel\":$(js "$KERNEL"),\"arch\":$(js "$ARCH"),\"device_hostname\":$(js "$DEVICE_HOSTNAME")"

MODEL=$(prop ro.product.model)
MAKER=$(prop ro.product.manufacturer)
ABI=$(prop ro.product.cpu.abi)
MEM_KB=$(adb -s "$SERIAL" shell cat /proc/meminfo 2>/dev/null | tr -d '\r' | sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\) kB$/\1/p' | head -n 1)
MEM_MB=""
case "$MEM_KB" in
    '' | *[!0-9]*) ;;
    *) MEM_MB=$((MEM_KB / 1024)) ;;
esac
THREADS=$(adb -s "$SERIAL" shell cat /proc/cpuinfo 2>/dev/null | tr -d '\r' | grep -c '^processor')
case "$THREADS" in
    '' | 0 | *[!0-9]*) THREADS="" ;;
esac
emit hardware "\"model\":$(js "$MODEL"),\"manufacturer\":$(js "$MAKER"),\"abi\":$(js "$ABI"),\"memory_mb\":$(jn "$MEM_MB"),\"cpu_threads\":$(jn "$THREADS")"

# storage (P2-D8): df -k of /data, /system and /cache (KiB; one line per mount point, /system may be the root
# `/` on system-as-root devices), the filesystem type from /proc/mounts. Sizes stay KiB here: mksh arithmetic is
# 32-bit, survey-ingest multiplies. A refused df (SELinux) gives no storage line.
MOUNTS=$(adb -s "$SERIAL" shell cat /proc/mounts 2>/dev/null | tr -d '\r')
DF=$(adb -s "$SERIAL" shell df -k /data /system /cache 2>/dev/null | tr -d '\r' | awk 'NR != 1 && $2 ~ /^[0-9]+$/ && !seen[$NF]++ { print $2, $NF }')
if [ -n "$DF" ]; then
    printf '%s\n' "$DF" | while read -r SIZE_KB MOUNT; do
        FS=$(printf '%s\n' "$MOUNTS" | awk -v m="$MOUNT" '$2 == m { fs = $3 } END { print fs }')
        emit storage "\"mount\":$(js "$MOUNT"),\"fs\":$(js "$FS"),\"size_kb\":$(jn "$SIZE_KB")"
    done
fi

# the eMMC (P2-D8): /sys/block/mmcblk0 size (512-byte sectors) and device/type (MMC = eMMC, SD = card). Only
# a positive number of sectors and the type SD or MMC are printed (P2-D8 R1: adbd without the v2 shell protocol,
# Android 6 and older, prints a refused `cat` on stdout with exit 0); no disk line when neither is valid.
EMMC_SECTORS=$(adb -s "$SERIAL" shell cat /sys/block/mmcblk0/size 2>/dev/null | tr -d '\r' | head -n 1)
EMMC_TYPE=$(adb -s "$SERIAL" shell cat /sys/block/mmcblk0/device/type 2>/dev/null | tr -d '\r' | head -n 1)
case "$EMMC_SECTORS" in
    '' | *[!0-9]*) EMMC_SECTORS="" ;;
    *[1-9]*) ;;
    *) EMMC_SECTORS="" ;; # 0: no size
esac
case "$EMMC_TYPE" in
    SD | MMC) ;;
    *) EMMC_TYPE="" ;;
esac
if [ -n "$EMMC_SECTORS$EMMC_TYPE" ]; then
    emit disk "\"source\":\"sysfs\",\"name\":\"mmcblk0\",\"size_sectors\":$(jn "$EMMC_SECTORS"),\"rota\":0,\"rm\":0,\"tran\":\"mmc\",\"model\":null,\"mmc_type\":$(js "$EMMC_TYPE")"
fi

ADDRS=$(adb -s "$SERIAL" shell ip -o -4 addr 2>/dev/null | tr -d '\r' | awk '{ print $2, $4 }')
if [ -n "$ADDRS" ]; then
    printf '%s\n' "$ADDRS" | while read -r IFNAME CIDR; do
        MAC=$(adb -s "$SERIAL" shell cat "/sys/class/net/$IFNAME/address" 2>/dev/null | tr -d '\r' | head -n 1)
        emit interface "\"ifname\":$(js "$IFNAME"),\"ip\":$(js "${CIDR%/*}"),\"mac\":$(js "$MAC")"
    done
else
    emit interface '"ifname":null,"ip":null,"mac":null'
fi
exit 0
