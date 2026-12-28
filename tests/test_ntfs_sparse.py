"""Sparse NTFS streams must retain record positions and corruption diagnostics."""
import pytest

from analizator.plugins.standard import ntfs_usn
from analizator.plugins.standard.ntfs_mft import iter_records
from tests.ntfs_build import record, usn_v2


@pytest.mark.parametrize("size", [1024, 2048, 4096])
def test_empty_mft_slots_and_corruption(size):
    data = record(0, [], size=size) + bytes(size) + b"BAAD".ljust(size, b"\0") + bytes(size - 1) + b"x"
    errors = []
    slots = list(iter_records(lambda o, n: data[o:o + n], len(data), errors))
    assert slots[0][1] is not None
    assert slots[1:] == [(1, None), (2, None), (3, None)]
    assert errors == ["$MFT record 3: no FILE signature"]


@pytest.mark.parametrize("gap", [4096, 4104, 4112, 8200, 65536])
def test_usn_after_padding_and_split_read(gap, monkeypatch):
    item = usn_v2(7, 1, "sample", 1, 1, 1)
    data = bytes(gap) + item + bytes(8192) + item[:-1]
    monkeypatch.setattr(ntfs_usn, "CHUNK", gap + 16)
    hits = list(ntfs_usn.iter_usn(lambda o, n: data[o:o + n], len(data)))
    assert [(r.offset, r.usn, r.name) for r in hits] == [(gap, 7, "sample")]
