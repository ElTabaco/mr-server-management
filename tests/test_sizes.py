"""P2-D8 (A4, A5): the shared RAM / Disk formatter (msm_inventory.sizes) of the vault generator, the CLI and -
in SQL - reporting.hardware. Synthetic sizes only."""

import pytest

from msm_inventory import sizes

GB = 1_000_000_000
TB = 1_000 * GB


@pytest.mark.parametrize(
    ("memory_mb", "text"),
    [
        (None, None),
        (1, "1 MiB"),
        (457, "457 MiB"),
        (1023, "1023 MiB"),
        (1024, "1.0 GiB"),
        (1848, "1.8 GiB"),  # a 2 GB board: MemTotal, not the nominal size
        (14745, "14.4 GiB"),
        (125747, "122.8 GiB"),
        (1075, "1.0 GiB"),  # 1.0498 -> 1.0
        (1076, "1.1 GiB"),  # 1.0508 -> 1.1 (half up on the exact value)
    ],
)
def test_ram_cell(memory_mb, text):
    assert sizes.format_ram(memory_mb) == text


@pytest.mark.parametrize(
    ("size", "text"),
    [
        (500_107_862_016, "500 GB"),
        (512_110_190_592, "512 GB"),
        (15_758_000_128, "16 GB"),
        (499_500_000_000, "500 GB"),
        (499_499_999_999, "499 GB"),
        (999_499_999_999, "999 GB"),
        (999_500_000_000, "1 TB"),  # rounds to 1000 GB -> TB
        (4_000_787_030_016, "4 TB"),
        (1_500_000_000_000, "1.5 TB"),
        (1_949_999_999_999, "1.9 TB"),
        (1_950_000_000_000, "2 TB"),
        (16 * TB, "16 TB"),
        (256_000_000, "256 MB"),  # below 1 GB: decimal MB, never "0 GB"
        (1, "0 MB"),
    ],
)
def test_size_text_is_decimal(size, text):
    assert sizes.format_size(size) == text


def _d(size):
    return {"size_bytes": size}


@pytest.mark.parametrize(
    ("disks", "text"),
    [
        ([], None),
        (None, None),
        ([_d(512_110_190_592)], "512 GB"),
        ([_d(4 * TB), _d(4 * TB), _d(500 * GB)], "2x 4 TB + 500 GB"),
        ([_d(500 * GB), _d(4_000_787_030_016), _d(4 * TB)], "2x 4 TB + 500 GB"),  # grouped by the label
        ([_d(None)], "?"),
        ([{}], "?"),
        ([_d(None), _d(256 * GB), _d(None)], "256 GB + 2x ?"),
        ([_d(16 * GB), _d(2 * TB), _d(16 * GB)], "2 TB + 2x 16 GB"),
    ],
)
def test_disk_cell_groups_physical_disks(disks, text):
    assert sizes.format_disks(disks) == text


def test_ties_order_by_label():
    # two groups with the same largest size cannot exist (same label = one group); equal labels merge
    assert sizes.format_disks([_d(1_000_400_000_000), _d(1 * TB)]) == "2x 1 TB"


@pytest.mark.parametrize("bad", [0, -1, True, 1.5, "1"])
def test_bad_values_are_refused(bad):
    with pytest.raises(ValueError):
        sizes.format_ram(bad)
    with pytest.raises(ValueError):
        sizes.format_size(bad)
