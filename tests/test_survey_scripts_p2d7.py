"""P2-D7: survey/host-survey.sh - inventory label ($1) + device_hostname (B1), one storage entry per source
device (B3), ARM CPU / board model and the Lenovo model form (B4), physical cores vs logical CPUs (CPU split),
os_name = the distro NAME only.

The script reads /proc, /sys and /etc through MSM_SURVEY_ROOT (unset on a real host = '/'), so these tests
give it a fake tree under tmp and fake `lscpu` / `df` on PATH. Every value is synthetic.
"""

import json
import os
import shutil
from pathlib import Path

import pytest
from test_survey_scripts import HOST_SURVEY, _run_copy, _validate

PATH = os.environ.get("PATH", "/usr/bin:/bin")


def _tree(tmp: Path, files: dict[str, str | bytes]) -> Path:
    root = tmp / "root"
    for rel, body in files.items():
        path = root / rel.lstrip("/")
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(body, bytes):
            path.write_bytes(body)
        else:
            path.write_text(body, encoding="utf-8")
    root.mkdir(exist_ok=True)
    return root


def _bin(tmp: Path, tools: dict[str, str]) -> Path:
    """A bin dir with sh scripts TOOL -> its stdout (printf %s)."""
    bin_dir = tmp / "fakebin"
    bin_dir.mkdir(exist_ok=True)
    for name, out in tools.items():
        script = bin_dir / name
        body = "".join(f"echo '{line}'\n" for line in out.splitlines())
        script.write_text("#!/bin/sh\n" + body, encoding="utf-8")
        script.chmod(0o500)
    return bin_dir


def _survey(tmp: Path, args=(), files=None, tools=None, hide=()):
    env = {"MSM_SURVEY_ROOT": str(_tree(tmp, files or {}))}
    path = PATH
    if tools:
        path = f"{_bin(tmp, tools)}:{path}"
    if hide:  # a PATH without the HIDE tools: symlinks of everything else the script needs
        mini = tmp / "minibin"
        mini.mkdir(exist_ok=True)
        for tool in (
            "cat",
            "uname",
            "date",
            "sed",
            "tr",
            "awk",
            "grep",
            "df",
            "head",
            "sort",
            "nproc",
            "id",
            "readlink",
        ):
            found = shutil.which(tool)
            if found and tool not in hide:
                os.symlink(found, mini / tool)
        path = f"{_bin(tmp, tools)}:{mini}" if tools else str(mini)
    env["PATH"] = path
    res, changed = _run_copy(tmp, HOST_SURVEY, list(args), env)
    assert res.returncode == 0, res.stderr
    assert changed == []
    lines = _validate(res.stdout)
    return lines, {d["kind"]: d["facts"] for d in lines}


# ---------------------------------------------------------------- B1 label + device_hostname


def test_b1_the_label_is_the_inventory_name_and_uname_n_is_the_device_hostname(tmp_path):
    lines, facts = _survey(tmp_path, ["mr-omega-device"])
    assert {d["host"] for d in lines} == {"mr-omega-device"}
    assert facts["os"]["device_hostname"] == os.uname().nodename


def test_b1_without_an_argument_the_label_stays_uname_n(tmp_path):
    lines, facts = _survey(tmp_path)
    assert {d["host"] for d in lines} == {os.uname().nodename}
    assert facts["os"]["device_hostname"] == os.uname().nodename


# ---------------------------------------------------------------- os_name


def test_os_name_is_the_distro_name_and_the_version_is_os_version(tmp_path):
    release = 'NAME="Omega Linux"\nVERSION_ID="26.04"\nPRETTY_NAME="Omega Linux 26.04.1 LTS"\nID=omega\n'
    _lines, facts = _survey(tmp_path, ["mr-omega-device"], files={"/etc/os-release": release})
    assert (facts["os"]["os_name"], facts["os"]["os_version"]) == ("Omega Linux", "26.04")


# ---------------------------------------------------------------- B4 + CPU split

ARM_CPUINFO = (
    "".join(
        f"processor\t: {i}\nBogoMIPS\t: 108.00\nFeatures\t: fp asimd\nCPU implementer\t: 0x41\n\n"
        for i in range(4)
    )
    + "Hardware\t: EXAMPLE\nModel\t\t: Example Omega Board Rev 1.1\n"
)
ARM_LSCPU = (
    "Architecture: aarch64\nCPU(s): 4\nVendor ID: ARM\nModel name: Cortex-A53\nThread(s) per core: 1\n"
    "Core(s) per cluster: 4\nSocket(s): -\nCluster(s): 1\n"
)
X86_CPUINFO = "".join(
    f"processor\t: {i}\nvendor_id\t: ExampleVendor\nmodel name\t: Example(R) CPU Omega 9000 @ 2.00GHz\n"
    f"physical id\t: 0\ncore id\t\t: {i % 4}\ncpu cores\t: 4\n\n"
    for i in range(8)
)
X86_LSCPU = (
    "Architecture: x86_64\nCPU(s): 8\nModel name: Example(R) CPU Omega 9000 @ 2.00GHz\n"
    "Thread(s) per core: 2\nCore(s) per socket: 4\nSocket(s): 1\n"
)


def test_b4_arm_cpu_from_lscpu_and_board_model_from_the_device_tree(tmp_path):
    files = {"/proc/cpuinfo": ARM_CPUINFO, "/proc/device-tree/model": b"Example Omega Board Rev 1.1\x00"}
    _lines, facts = _survey(tmp_path, ["mr-eta-device"], files=files, tools={"lscpu": ARM_LSCPU})
    hw = facts["hardware"]
    assert hw["cpu"] == "Cortex-A53"
    assert hw["product"] == "Example Omega Board Rev 1.1"  # NUL stripped
    assert (hw["cpu_cores"], hw["cpu_threads"]) == (4, 4)


def test_b4_x86_output_is_unchanged_and_cores_are_physical(tmp_path):
    _lines, facts = _survey(tmp_path, files={"/proc/cpuinfo": X86_CPUINFO}, tools={"lscpu": X86_LSCPU})
    hw = facts["hardware"]
    assert hw["cpu"] == "Example(R) CPU Omega 9000 @ 2.00GHz"
    assert (hw["cpu_cores"], hw["cpu_threads"]) == (4, 8)


def test_cpu_without_lscpu_falls_back_to_cpuinfo(tmp_path):
    _lines, facts = _survey(tmp_path, files={"/proc/cpuinfo": X86_CPUINFO}, hide=("lscpu",))
    hw = facts["hardware"]
    assert hw["cpu"] == "Example(R) CPU Omega 9000 @ 2.00GHz"
    assert (hw["cpu_cores"], hw["cpu_threads"]) == (4, 8)


def _dmi(vendor: str, name: str, version: str) -> dict:
    d = "/sys/class/dmi/id/"
    return {
        d + "sys_vendor": vendor + "\n",
        d + "product_name": name + "\n",
        d + "product_version": version + "\n",
    }


@pytest.mark.parametrize(
    ("vendor", "name", "version", "model"),
    [
        ("LENOVO", "21XX000OMG", "ThinkPad Omega Gen 9", "ThinkPad Omega Gen 9 (21XX000OMG)"),
        ("LENOVO", "83ZZ", "IdeaPad 9 2-in-1 14OMG9", "IdeaPad 9 2-in-1 14OMG9 (83ZZ)"),
        ("LENOVO", "21XX000OMG", "None", "21XX000OMG"),
        ("LENOVO", "21XX000OMG", "To be filled by O.E.M.", "21XX000OMG"),
        ("LENOVO", "21XX000OMG", "", "21XX000OMG"),
        ("Example Systems", "Omega Box 9", "1.0", "Omega Box 9"),
        ("Example Systems", "Omega Box 9", "Omega Rev A", "Omega Box 9"),
    ],
)
def test_b4_lenovo_model_is_version_and_product_name(tmp_path, vendor, name, version, model):
    _lines, facts = _survey(tmp_path, files=_dmi(vendor, name, version))
    assert facts["hardware"]["product"] == model
    assert facts["hardware"]["vendor"] == vendor


def test_b4_dmi_wins_over_the_device_tree(tmp_path):
    files = {**_dmi("Example Systems", "Omega Box 9", "1.0"), "/proc/device-tree/model": b"Other Board\x00"}
    _lines, facts = _survey(tmp_path, files=files)
    assert facts["hardware"]["product"] == "Omega Box 9"


# ---------------------------------------------------------------- B3 bind mounts

NAS_DF = (
    "Filesystem Type 1024-blocks Used Available Capacity Mounted on\n"
    "/dev/mapper/cachedev_9 btrfs 2097152 1 2097151 1% /volume9\n"
    "/dev/mapper/cachedev_9 btrfs 2097152 1 2097151 1% /volume9/@appdata/ContainerManager/all_shares/omega\n"
    "/dev/mapper/cachedev_9 btrfs 2097152 1 2097151 1% /volume9/@appdata/ContainerManager/all_shares/eta\n"
    "/dev/md9 ext4 1048576 1 1048575 1% /\n"
    "/dev/sdz2 ext4 1048576 1 1048575 1% /mnt/theta/inner\n"
    "/dev/sdz2 ext4 1048576 1 1048575 1% /mnt/theta\n"
    "/dev/sdz1 vfat 1024 1 1023 1% /boot/efi\n"
)


def test_b3_bind_mounts_give_one_entry_per_source_device_with_the_shortest_mount(tmp_path):
    lines, _facts = _survey(tmp_path, tools={"df": NAS_DF})
    storage = [d["facts"] for d in lines if d["kind"] == "storage"]
    assert [s["mount"] for s in storage] == ["/volume9", "/", "/mnt/theta", "/boot/efi"]
    assert storage[0] == {"mount": "/volume9", "fs": "btrfs", "size_mb": 2048}


def test_p2d7_survey_output_is_ingestable(tmp_path):
    """The whole fake-tree output parses (x86 + Lenovo + NAS df), with the label given as $1."""
    from msm_inventory.ingest import survey

    files = {"/proc/cpuinfo": X86_CPUINFO, **_dmi("LENOVO", "21XX000OMG", "ThinkPad Omega Gen 9")}
    lines, _facts = _survey(
        tmp_path, ["mr-omega-device"], files=files, tools={"lscpu": X86_LSCPU, "df": NAS_DF}
    )
    parsed = survey.parse("".join(json.dumps(d) + "\n" for d in lines), "mr-omega-device")
    assert parsed.facts["hardware"]["model"] == "ThinkPad Omega Gen 9 (21XX000OMG)"
    assert parsed.facts["hardware"]["cpu_threads"] == 8 and parsed.device_hostname == os.uname().nodename
    assert "flagged-storage" not in parsed.other
