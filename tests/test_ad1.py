import hashlib
import os
import struct
import zlib
from pathlib import Path

import pytest

from analizator.imageio.ad1 import AD1


class Memory:
    name = "test.ad1"
    closed = False

    def __init__(self, data: bytes):
        self.data = data
        self.size = len(data)

    def pread(self, n: int, offset: int) -> bytes:
        assert 0 <= n <= 131072 and 0 <= offset <= self.size - n
        return self.data[offset : offset + n]

    def close(self) -> None:
        self.closed = True


def sample(last: bytes = zlib.compress(b"XYZ")) -> bytes:
    data = bytearray(512 + 92)
    struct.pack_into("<16s8xII8xI", data, 0, b"ADSEGMENTEDFILE", 1, 1, 512)
    struct.pack_into("<16sI4xI8xQI", data, 512, b"ADLOGICALIMAGE", 4, 65536, 92, 0)
    first = zlib.compress(b"A" * 65536)
    name = b"../label"
    start = 92 + 56 + len(name)
    middle = start + 32 + len(first)
    end = middle + len(last)
    data.extend(struct.pack("<5QII", 0, 0, end, start, 65539, 0, len(name)))
    data.extend(name + bytes(8))
    data.extend(struct.pack("<4Q", 2, start + 32, middle, end))
    return bytes(data) + first + last


def test_range():
    reader = AD1(Memory(sample()))
    assert reader.items[0].name == "../label"
    assert reader.read_at(92, 65534, 30) == b"AAXYZ"
    assert reader.read_at(92, 65539, 2) == b""
    with pytest.raises(ValueError):
        reader.read_at(92, -1, 1)
    with pytest.raises(ValueError):
        reader.read_at(92, 0, 4194305)


@pytest.mark.parametrize(
    "at,value",
    [
        (28, 2),
        (528, 3),
        (604, 92),
        (612, 999999),
        (648, 4097),
        (660, 1),
        (668, 3),
        (676, 0),
        (692, 999999),
    ],
)
def test_bad_structure(at, value):
    data = bytearray(sample())
    struct.pack_into("<I", data, at, value)
    with pytest.raises(ValueError):
        AD1(Memory(bytes(data)))


@pytest.mark.parametrize(
    "last",
    [
        b"bad",
        zlib.compress(b"XYZ")[:-1],
        zlib.compress(b"XYZ") + b"tail",
        zlib.compress(bytes(1000000)),
    ],
)
def test_bad_chunk(last):
    reader = AD1(Memory(sample(last)))
    assert reader.read_at(92, 0, 1) == b"A"
    with pytest.raises(ValueError):
        reader.read_at(92, 65536, 1)


def test_ftk_multi():
    path = os.environ.get("ANALIZATOR_TEST_AD1")
    if not path:
        pytest.skip("Set ANALIZATOR_TEST_AD1 to lean-multi-ntfs-c9.ad1")
    assert Path(path).stat().st_size == 35556
    data = Path(path).read_bytes()
    assert (
        hashlib.sha256(data).hexdigest()
        == "793d0a2e9e50c06ffab827de51db4a42d3bb22e22e4e4470484aa10b4a311415"
    )
    reader = AD1(Memory(data))
    assert len(reader.items) == 15
    assert sum(i.parent == 0 for i in reader.items) == 2
    files = {i.name: i for i in reader.items if i.kind != 5}
    assert len(files) == 9
    assert files["extra"].parent == files["readme.txt"].key
    assert files["to-delete.txt"].kind == 2
    # lean_manifest.txt from abrignoni/ewfprobe, before imaging.
    expected = {
        "pattern-100k.bin": (102400, "7e273ecc3a5e329add28f1a9220f3359cc9c3b21"),
        "second.txt": (15, "4ac0f5539be89bbedaae85edaf4e29c7e6badd7c"),
        "exact-64k.bin": (65536, "c72f261fdd29e101464103851a1098318e2ce2da"),
        "empty.bin": (0, "da39a3ee5e6b4b0d3255bfef95601890afd80709"),
        "hidden.txt": (13, "c15cef0711ebb0136ebe443e74dc6900e62a6b57"),
        "readme.txt": (21, "f33c13f71befe11ce5f2f828b3a0ca5ecad9a811"),
        "readonly.txt": (16, "bd1fab7a2d65afc13d20451302ea70230e735fa4"),
    }
    for name, (size, digest) in expected.items():
        item = files[name]
        assert item.size == size
        raw = reader.read_at(item.key, 0, size)
        assert hashlib.sha1(raw, usedforsecurity=False).hexdigest() == digest
    for name in ("extra", "to-delete.txt"):
        item = files[name]
        assert len(reader.read_at(item.key, 0, item.size)) == item.size
    with pytest.raises(IsADirectoryError):
        reader.read_at(reader.items[0].key, 0, 10)


def test_invalid_middle_pointer():
    data = bytearray(sample())
    struct.pack_into("<Q", data, 684, 1)
    reader = AD1(Memory(bytes(data)))
    with pytest.raises(ValueError, match="bounds"):
        reader.read_at(92, 0, 1)


def test_short_read():
    blob = Memory(sample())
    blob.data = blob.data[:-1]
    reader = AD1(blob)
    with pytest.raises(ValueError, match="truncated"):
        reader.read_at(92, 65536, 1)
