"""T37: read-only survey scripts (plan 1.9 Survey; A2, s3).

survey/host-survey.sh (POSIX sh, run on the host: `ssh HOST sh -s < host-survey.sh`) and survey/adb-survey.sh
SERIAL (through adb) print msm-survey/3 JSON lines on stdout and change nothing. Checked three ways: a static
rule over the script text (no write redirection except /dev/null and fd dups, no rm/mv/cp/tee/sed -i/sudo/
package managers/systemctl state verbs, adb only with read-only shell commands), a real run in this container
with a `find -newer`-style scan for new files, and the output schema. Every spawn goes through run_tool (the
scripts are copied into tmp and run as kind `stub`; shellcheck, when found, likewise).
"""

import json
import os
import re
import shutil
import time
from pathlib import Path

import pytest
from subproc import REPO, run_tool

HOST_SURVEY = REPO / "survey" / "host-survey.sh"
ADB_SURVEY = REPO / "survey" / "adb-survey.sh"
FAKE_ADB = REPO / "tests" / "fixtures" / "stubs" / "fake-adb"
KINDS = {
    "os",
    "hardware",
    "interface",
    "storage",
    "export",
    "disk",
    "lsblk",
    "service",
    "listen",
    "container",
}
TS = re.compile(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ")

# ---------------------------------------------------------------- static rule

COMMAND_POS = r"(?:^|[|;&(`]|\$\(|\bthen\b|\bdo\b|\belse\b|\bexec\b)\s*"
FORBIDDEN = [
    COMMAND_POS + r"(?:sudo|su|doas|rm|rmdir|mv|cp|tee|dd|install|mkdir|touch|chmod|chown|chgrp|ln|truncate|"
    r"mkfs\S*|mount|umount|kill|pkill|killall|reboot|shutdown|poweroff|halt|apt|apt-get|dpkg|dnf|yum|rpm|"
    r"zypper|apk|pacman|snap|flatpak|pip3?|npm|curl|wget|nc|ssh|scp|rsync|crontab|useradd|usermod|passwd|"
    r"iptables|nft|modprobe|insmod|sysctl|hostnamectl|timedatectl|podman\s+(?!ps\b)\S+|docker\s+(?!ps\b)\S+)\b",
    r"\bsed\s+(?:-[a-zA-Z]*i|--in-place)",
    r"\bsystemctl\s+(?:--\S+\s+)*(?:start|stop|restart|reload|try-restart|reload-or-restart|enable|disable|"
    r"reenable|mask|unmask|kill|isolate|set-\S+|edit|daemon-reload|daemon-reexec|reset-failed|link|preset)\b",
    r"\bawk\b[^\n]*(?:print|printf)[^\n]*>",  # awk output redirection
]
ADB_OK = re.compile(
    r"\badb\s+(?:-s\s+\"?\$\w+\"?\s+)?(?:shell\s+(?:getprop|cat|ip|df|uname|settings\s+get)\b|get-state\b)"
)


def _code_lines(text: str) -> list[tuple[int, str]]:
    out = []
    for no, line in enumerate(text.splitlines(), 1):
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        out.append((no, re.sub(r"\s#\s.*$", "", line)))
    return out


def violations(text: str) -> list[str]:
    found = []
    for no, line in _code_lines(text):
        for rx in FORBIDDEN:
            if re.search(rx, line):
                found.append(f"{no}: forbidden command")
        # any redirection that is not to /dev/null or an fd dup (>&2, 2>&1) writes a file
        for m in re.finditer(r"(\d*)(>>?|<>)(\s*)(&\d|/dev/null)?", line):
            if m.group(4) is None:
                found.append(f"{no}: write redirection")
        for m in re.finditer(COMMAND_POS + r"adb\b", line):  # every adb call: read-only commands only
            if not ADB_OK.match(line[m.end() - 3 :]):
                found.append(f"{no}: adb is used for more than read-only shell commands")
    return found


@pytest.mark.parametrize("script", [HOST_SURVEY, ADB_SURVEY], ids=["host", "adb"])
def test_static_rule_holds(script):
    text = script.read_text(encoding="utf-8")
    assert text.startswith("#!/bin/sh\n")
    assert violations(text) == []


@pytest.mark.parametrize(
    "line",
    [
        "rm -f /etc/x",
        "x=$(mv a b)",
        "echo hi | tee out.txt",
        "sed -i 's/a/b/' f",
        "sudo cat /etc/shadow",
        "apt-get install foo",
        "dnf install foo",
        "systemctl restart nginx",
        "systemctl --user stop x",
        "echo x > /tmp/out",
        "echo x >> log",
        "date 2> err.log",
        "awk '{ print > \"f\" }' g",
        'adb -s "$SERIAL" shell settings put global x 1',
        'adb -s "$SERIAL" reboot',
        "adb install app.apk",
        "podman rm box",
    ],
)
def test_the_static_rule_bites(line):
    assert violations(f"#!/bin/sh\n{line}\n") != []


def test_the_static_rule_allows_dev_null_and_fd_dups():
    ok = "#!/bin/sh\nx=$(cat /proc/meminfo 2>/dev/null)\necho a >&2\ncommand -v ip >/dev/null 2>&1\n"
    assert violations(ok) == []


# ---------------------------------------------------------------- shellcheck


def _shellcheck() -> str | None:
    found = os.environ.get("SHELLCHECK") or shutil.which("shellcheck")
    return found if found and os.path.isfile(found) else None


@pytest.mark.parametrize("script", [HOST_SURVEY, ADB_SURVEY], ids=["host", "adb"])
def test_shellcheck_clean(tmp_path, script):
    tool = _shellcheck()
    if tool is None:
        if os.environ.get("CI"):  # B18-n2: CI installs shellcheck - a missing one must fail, never skip
            pytest.fail("shellcheck is required in CI (set SHELLCHECK=PATH)")
        pytest.skip("shellcheck not installed (set SHELLCHECK=PATH)")
    local = tmp_path / "shellcheck"
    shutil.copy(tool, local)
    local.chmod(0o700)
    copy = tmp_path / script.name
    shutil.copy(script, copy)
    res = run_tool("stub", [str(local), "-s", "sh", "-S", "style", str(copy)], {}, tmp_path, cwd=tmp_path)
    assert res.returncode == 0, res.stdout + res.stderr


# ---------------------------------------------------------------- runs


def _validate(stdout: str) -> list[dict]:
    lines = [json.loads(x) for x in stdout.splitlines()]
    assert lines, "no output"
    for doc in lines:
        assert set(doc) == {"format", "host", "at", "kind", "facts"}, doc
        assert doc["format"] == "msm-survey/3"  # P2-D7 R1: cpu_cores = physical cores; P2-D8: disks
        assert isinstance(doc["host"], str) and doc["host"]
        assert TS.fullmatch(doc["at"])
        assert doc["kind"] in KINDS
        assert isinstance(doc["facts"], dict) and doc["facts"]
        for key, value in doc["facts"].items():
            assert re.fullmatch(r"[a-z][a-z0-9_]*", key)
            assert value is None or isinstance(
                value, str | int | list | dict if doc["kind"] == "lsblk" else str | int | list
            )
    assert len({d["host"] for d in lines}) == 1 and len({d["at"] for d in lines}) == 1
    return lines


def _new_files(roots: list[Path], since: float) -> list[str]:
    """find ROOT -newer MARKER: every file or dir changed after SINCE."""
    out = []
    for root in roots:
        for base, dirs, names in os.walk(root):
            for name in dirs + names:
                path = os.path.join(base, name)
                try:
                    if os.lstat(path).st_mtime > since:
                        out.append(path)
                except FileNotFoundError:
                    continue
    return out


def _run_copy(tmp: Path, script: Path, args: list[str], env: dict):
    work = tmp / "work"
    for d in ("work", "home", "t"):
        (tmp / d).mkdir(exist_ok=True)
    copy = tmp / "scripts" / script.name
    copy.parent.mkdir(exist_ok=True)
    if copy.exists():
        copy.unlink()
    shutil.copy(script, copy)
    copy.chmod(0o500)
    base = {"HOME": str(tmp / "home"), "TMPDIR": str(tmp / "t")}
    marker = time.time()
    time.sleep(0.05)
    res = run_tool("stub", [str(copy), *args], {**base, **env}, tmp, cwd=work)
    changed = _new_files([tmp / "work", tmp / "home", tmp / "t"], marker)
    return res, changed


def test_host_survey_runs_read_only_and_prints_msm_survey_1(tmp_path):
    res, changed = _run_copy(tmp_path, HOST_SURVEY, [], {})
    assert res.returncode == 0, res.stderr
    assert changed == []
    lines = _validate(res.stdout)
    kinds = {d["kind"] for d in lines}
    assert {"os", "hardware", "interface", "storage", "listen", "service"} <= kinds
    hw = next(d["facts"] for d in lines if d["kind"] == "hardware")
    assert isinstance(hw["cpu_cores"], int) and isinstance(hw["memory_mb"], int)
    os_facts = next(d["facts"] for d in lines if d["kind"] == "os")
    assert os_facts["kernel"] and os_facts["arch"]
    assert any(d["facts"].get("ifname") == "lo" for d in lines if d["kind"] == "interface")


def test_host_survey_reports_null_for_a_missing_tool(tmp_path):
    """PATH without ip/ss/systemctl/podman/docker/lsblk: the facts are null, the script still succeeds."""
    bin_dir = tmp_path / "minbin"
    bin_dir.mkdir()
    for tool in ("cat", "uname", "date", "sed", "tr", "awk", "grep", "df", "head", "nproc", "hostname"):
        found = shutil.which(tool)
        if found:
            os.symlink(found, bin_dir / tool)
    res, changed = _run_copy(tmp_path, HOST_SURVEY, [], {"PATH": str(bin_dir)})
    assert res.returncode == 0, res.stderr
    assert changed == []
    lines = _validate(res.stdout)
    listen = [d["facts"] for d in lines if d["kind"] == "listen"]
    assert listen == [{"proto": None, "address": None, "port": None}]
    service = [d["facts"] for d in lines if d["kind"] == "service"]
    assert service == [{"name": None}]


# ---------------------------------------------------------------- storage sizes (ingest size_mb contract)

# `df -PT` lines: a pseudo-like filesystem of size 0, a real one below 1 MiB (efivarfs on UEFI cloud runners
# is such a case), an exact 1 GiB one and one 1 KiB above 1 GiB.
FAKE_DF_LINES = (
    "Filesystem     Type     1024-blocks    Used Available Capacity Mounted on",
    "example-zero   efivarfs           0       0         0       -  /mnt/example-zero",
    "example-half   vfat             512      12       500       3%  /mnt/example-half",
    "/dev/example1  ext4         1048576  100000    948576      10%  /mnt/example-gib",
    "/dev/example2  xfs          1048577       1   1048576       1%  /mnt/example-gib-plus",
)


def fake_df(tmp: Path) -> Path:
    """A bin dir with a `df` that answers every call with FAKE_DF_LINES (no real mount is read)."""
    bin_dir = tmp / "dfbin"
    bin_dir.mkdir()
    script = bin_dir / "df"
    script.write_text("#!/bin/sh\n" + "".join(f"echo '{line}'\n" for line in FAKE_DF_LINES), encoding="utf-8")
    script.chmod(0o500)
    return bin_dir


def test_storage_size_mb_is_rounded_up_and_never_0(tmp_path):
    """The ingest takes size_mb only as a positive integer or null: a size below 1 MiB rounds up to 1 (never
    0), a filesystem reporting size 0 is listed with size_mb null, whole MiB are kept, a partial MiB rounds
    up."""
    env = {"PATH": f"{fake_df(tmp_path)}:{os.environ.get('PATH', '/usr/bin:/bin')}"}
    res, changed = _run_copy(tmp_path, HOST_SURVEY, [], env)
    assert res.returncode == 0, res.stderr
    assert changed == []
    storage = [d["facts"] for d in _validate(res.stdout) if d["kind"] == "storage"]
    assert storage == [
        {"mount": "/mnt/example-zero", "fs": "efivarfs", "size_mb": None},
        {"mount": "/mnt/example-half", "fs": "vfat", "size_mb": 1},
        {"mount": "/mnt/example-gib", "fs": "ext4", "size_mb": 1024},
        {"mount": "/mnt/example-gib-plus", "fs": "xfs", "size_mb": 1025},
    ]


def _fake_adb_path(tmp: Path) -> Path:
    bin_dir = tmp / "adbbin"
    bin_dir.mkdir()
    shutil.copy(FAKE_ADB, bin_dir / "adb")
    (bin_dir / "adb").chmod(0o500)
    return bin_dir


def test_adb_survey_with_the_fake_adb(tmp_path):
    bin_dir = _fake_adb_path(tmp_path)
    log = tmp_path / "adblog" / "calls"
    log.parent.mkdir()
    env = {"PATH": f"{bin_dir}:{os.environ.get('PATH', '/usr/bin:/bin')}", "FAKE_ADB_LOG": str(log)}
    res, changed = _run_copy(tmp_path, ADB_SURVEY, ["omega-serial-01", "mr-eta-device"], env)
    assert res.returncode == 0, res.stderr
    assert changed == []
    lines = _validate(res.stdout)
    assert {d["host"] for d in lines} == {"mr-eta-device"}
    facts = {d["kind"]: d["facts"] for d in lines}
    assert facts["os"]["os_name"] == "Android" and facts["os"]["os_version"] == "14"
    assert facts["hardware"]["model"] == "omega-tablet" and facts["hardware"]["memory_mb"] == 3814
    calls = [json.loads(x) for x in log.read_text(encoding="utf-8").splitlines()]
    assert calls[0] == ["-s", "omega-serial-01", "get-state"]
    assert all(c[:3] in _READ_ONLY_PREFIXES for c in calls), calls
    assert {c[3] for c in calls[1:]} <= {"getprop", "cat", "uname", "ip", "settings", "df"}
    assert all(c[4] == "get" for c in calls if c[3:4] == ["settings"])


_READ_ONLY_PREFIXES = [
    ["-s", "omega-serial-01", "get-state"],
    ["-s", "omega-serial-01", "shell"],
]


def test_adb_survey_without_adb_or_device_fails_closed(tmp_path):
    res, changed = _run_copy(tmp_path, ADB_SURVEY, ["omega-serial-01"], {"PATH": "/nonexistent"})
    assert res.returncode == 2 and "adb" in res.stderr and res.stdout == ""
    bin_dir = _fake_adb_path(tmp_path)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin", "FAKE_ADB_OFFLINE": "1"}
    res, changed = _run_copy(tmp_path, ADB_SURVEY, ["omega-serial-01"], env)
    assert res.returncode == 3 and res.stdout == "" and changed == []


def test_adb_survey_needs_a_serial(tmp_path):
    res, _changed = _run_copy(tmp_path, ADB_SURVEY, [], {})
    assert res.returncode == 2


# ---------------------------------------------------------------- B15:s1 rootless podman creates state


def _fake_engine_path(tmp: Path, uid: int) -> tuple[Path, Path]:
    """A bin dir with a fake `podman` that logs every call and a fake `id` answering UID (no real podman)."""
    bin_dir = tmp / "enginebin"
    bin_dir.mkdir()
    log = tmp / "podman.log"
    podman = bin_dir / "podman"
    podman.write_text(f'#!/bin/sh\nprintf "%s\\n" "$*" >> "{log}"\necho omega-box-app\n', encoding="utf-8")
    podman.chmod(0o500)
    ident = bin_dir / "id"
    ident.write_text(f'#!/bin/sh\n[ "$1" = "-u" ] && echo {uid} && exit 0\nexit 1\n', encoding="utf-8")
    ident.chmod(0o500)
    return bin_dir, log


def test_b15_s1_podman_is_never_run_where_its_storage_does_not_exist(tmp_path):
    """Every rootless podman command initialises the user's storage + a pause process: the survey must not."""
    bin_dir, log = _fake_engine_path(tmp_path, 1000)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
    res, changed = _run_copy(tmp_path, HOST_SURVEY, [], env)
    assert res.returncode == 0, res.stderr
    assert not log.exists()
    found = [d for d in _validate(res.stdout) if d["kind"] == "container"]
    assert not [d for d in found if d["facts"]["engine"] == "podman"]


def test_b15_s1_podman_is_run_where_the_users_storage_exists(tmp_path):
    bin_dir, log = _fake_engine_path(tmp_path, 1000)
    (tmp_path / "home" / ".local" / "share" / "containers" / "storage").mkdir(parents=True)
    env = {"PATH": f"{bin_dir}:/usr/bin:/bin"}
    res, _changed = _run_copy(tmp_path, HOST_SURVEY, [], env)
    assert res.returncode == 0, res.stderr
    assert log.read_text(encoding="utf-8").startswith("ps ")
    names = [d["facts"]["name"] for d in _validate(res.stdout) if d["kind"] == "container"]
    assert "omega-box-app" in names


def test_b15_s1_root_uses_the_system_storage_path(tmp_path):
    """uid 0: only /var/lib/containers/storage counts (absent in this container), the user's dir does not."""
    if os.path.isdir("/var/lib/containers/storage"):
        pytest.skip("this host has a system container storage")
    bin_dir, log = _fake_engine_path(tmp_path, 0)
    (tmp_path / "home" / ".local" / "share" / "containers" / "storage").mkdir(parents=True)
    res, _changed = _run_copy(tmp_path, HOST_SURVEY, [], {"PATH": f"{bin_dir}:/usr/bin:/bin"})
    assert res.returncode == 0, res.stderr
    assert not log.exists()
