"""R5.3 — resume at the next byte or record after closing an iterator."""
import gzip
from pathlib import Path

import pytest

from analizator import carve
from analizator.plugins.standard import ntfs_mft, ntfs_usn
from tests import ntfs_build

PDF = b"%PDF-1.7 abc%%EOF"


def test_dense_window_and_offsets():
    data = (PDF + bytes(8192 - len(PDF))) * 32
    calls = []

    def read(o, n):
        calls.append((o, n))
        return data[o:o+n]

    assert list(carve.carve_range(read, 0, len(data), list(carve.TYPES))) == [
        ("pdf", i * 8192, len(PDF)) for i in range(32)]
    assert calls == [(0, len(data))]
    find = carve._carve_start_at
    if find:
        assert find(data, b"%PD", 1) == 8192
        assert find(data, b"%PD", len(data) + 1) == len(data)
        assert find(data, b"%PD%PD", 3) == 3


@pytest.mark.parametrize("split", range(1, 8))
def test_adjacent_split_resume(monkeypatch, split):
    monkeypatch.setattr(carve, "WINDOW", 8192)
    start = 7
    second = start + carve.WINDOW - split
    first = second - len(PDF)
    data = bytes(first) + PDF * 2 + b"%PDF-1.7 truncated"

    def scan(offset):
        return carve.carve_range(lambda o, n: data[o:o+n], offset, len(data), list(carve.TYPES))

    expected = [("pdf", i, len(PDF)) for i in (first, second)]
    assert list(scan(start)) == expected
    it = scan(start)
    hit = next(it)
    it.close()
    assert [hit, *scan(hit[1] + hit[2])] == expected


def test_mft_and_usn_resume(monkeypatch):
    image = gzip.decompress((Path(__file__).parent / "data/ntfs.raw.gz").read_bytes())
    mft = image[16384:16384 + 16 * 1024] + b"FILE"
    monkeypatch.setattr(ntfs_mft, "CHUNK", 4096)
    errors = []

    def records(start):
        return ntfs_mft.iter_records(lambda o, n: mft[o:o+n], len(mft), errors, start)

    full = list(records(0))
    assert [i for i, _ in full] == list(range(16))
    assert len(errors) == 1 and "trailing" in errors.pop()
    it = records(0)
    prefix = [next(it) for _ in range(5)]
    it.close()
    assert prefix + list(records(5)) == full
    assert len(errors) == 1 and "trailing" in errors.pop()

    row = ntfs_build.usn_v2(12, 1000000000, "file.txt", 1, 7, 5)
    journal = row * 9 + row[:14]
    monkeypatch.setattr(ntfs_usn, "CHUNK", 2 * len(row) + 16)

    def changes(start):
        return ntfs_usn.iter_usn(lambda o, n: journal[o:o+n], len(journal), start, errors=errors)

    rows = list(changes(0))
    assert [r.offset for r in rows] == list(range(0, 9 * len(row), len(row)))
    assert len(errors) == 1 and "incomplete" in errors.pop()
    stream = changes(0)
    item = next(stream)
    stream.close()
    assert [item, *changes(item.offset + len(row))] == rows
    assert len(errors) == 1 and "incomplete" in errors.pop()
