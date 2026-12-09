#!/bin/sh
# adb-survey.sh SERIAL [HOST] - read-only survey of an ADB-only device (plan 1.9 Survey; A2, s3; T37).
#
# Prints msm-survey/1 JSON lines on stdout (kinds os, hardware, interface); HOST defaults to the SERIAL.
# Uses adb only for `get-state` and `shell getprop|cat|uname|ip` - nothing is installed, pushed, set or
# rebooted, and no file is written here or on the device. Exit 2: usage / adb missing; 3: device not ready.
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
    printf '{"format":"msm-survey/1","host":%s,"at":%s,"kind":"%s","facts":{%s}}\n' \
        "$(js "$HOST")" "$(js "$AT")" "$1" "$2"
}

VERSION=$(prop ro.build.version.release)
SDK=$(prop ro.build.version.sdk)
KERNEL=$(adb -s "$SERIAL" shell uname -r 2>/dev/null | tr -d '\r' | head -n 1)
ARCH=$(adb -s "$SERIAL" shell uname -m 2>/dev/null | tr -d '\r' | head -n 1)
emit os "\"os_name\":\"Android\",\"os_version\":$(js "$VERSION"),\"sdk\":$(jn "$SDK"),\"kernel\":$(js "$KERNEL"),\"arch\":$(js "$ARCH")"

MODEL=$(prop ro.product.model)
MAKER=$(prop ro.product.manufacturer)
ABI=$(prop ro.product.cpu.abi)
MEM_KB=$(adb -s "$SERIAL" shell cat /proc/meminfo 2>/dev/null | tr -d '\r' | sed -n 's/^MemTotal:[[:space:]]*\([0-9]*\) kB$/\1/p' | head -n 1)
MEM_MB=""
case "$MEM_KB" in
    '' | *[!0-9]*) ;;
    *) MEM_MB=$((MEM_KB / 1024)) ;;
esac
emit hardware "\"model\":$(js "$MODEL"),\"manufacturer\":$(js "$MAKER"),\"abi\":$(js "$ABI"),\"memory_mb\":$(jn "$MEM_MB")"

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
