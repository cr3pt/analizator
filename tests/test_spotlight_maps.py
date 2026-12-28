# FILE: tests/test_spotlight_maps.py
"""dbStr-N.map files (T-029c): synthetic maps in the layout macOS 27 writes, hostile variants, root paths."""
import random
import struct

import pytest

from analizator.artifacts import macos_spotlight_maps as dbstr
from analizator.artifacts.macos_spotlight_format import SpotlightError, Store
from analizator.plugins.standard.macos_spotlight import paths


def make_map(values: list[bytes]) -> tuple[bytes, bytes, bytes]:
    data, offs = bytearray(b"\x01\x00"), [0]  # slot 0: the dummy value
    for v in values:
        offs.append(len(data))
        data += bytes([len(v)]) + v
    header = bytearray(56)
    header[:8] = dbstr.SIGNATURE
    struct.pack_into("<IIII", header, 20, len(data), 4096, len(offs), len(data))
    return bytes(header), struct.pack(f"<{len(offs)}I", *offs).ljust(4096, b"\0"), bytes(data).ljust(4096, b"\0")


TYPES = make_map([b"\x00\x00_kMDXXXX___DUMMY\0", b"\x0b\x02_kMDItemFileName\0"])
VALUES = make_map([b"public.message\0", b"public.plain-text\0"])
LISTS = make_map([b"\x08" + struct.pack("<II", 1, 2)])


def test_tables_from_maps():
    assert dbstr.types(TYPES) == {1: (0, 0, "_kMDXXXX___DUMMY"), 2: (0x0B, 0x02, "_kMDItemFileName")}
    assert dbstr.values(VALUES) == {1: "public.message", 2: "public.plain-text"}
    assert dbstr.indexes(LISTS) == {1: [1, 2]}


def test_store_loads_only_missing_tables():
    head = bytearray(4096)
    head[:4] = b"8tsd"
    asked: list[int] = []

    def maps(n):
        asked.append(n)
        return {1: TYPES, 2: VALUES}.get(n, LISTS)

    st = Store(bytes(head), maps)
    assert asked == [1, 2, 4, 5] and st.values[2] == "public.plain-text" and st.lists == {1: [1, 2]}
    with pytest.raises(SpotlightError, match="dbStr"):
        Store(bytes(head))


@pytest.mark.parametrize("patch", [(0, b"X"), (20, struct.pack("<I", 1 << 20)), (28, struct.pack("<I", 5000))])
def test_hostile_headers(patch):
    h = bytearray(TYPES[0])
    h[patch[0]:patch[0] + len(patch[1])] = patch[1]
    with pytest.raises(SpotlightError):
        dbstr.types((bytes(h), TYPES[1], TYPES[2]))


def test_hostile_offsets_and_sizes():
    offs = bytearray(TYPES[1])
    struct.pack_into("<I", offs, 4, 4000)  # beyond the used data size
    with pytest.raises(SpotlightError, match="outside"):
        dbstr.types((TYPES[0], bytes(offs), TYPES[2]))
    data = bytearray(TYPES[2])
    data[2] = 0x7F  # value size past the end of the data
    with pytest.raises(SpotlightError, match="outside"):
        dbstr.types((TYPES[0], TYPES[1], bytes(data)))


def test_mutations_only_raise_spotlight_error():
    rng = random.Random(7)
    for _ in range(500):
        files = [bytearray(f) for f in LISTS]
        for _ in range(rng.randint(1, 4)):
            f = files[rng.randrange(3)]
            f[rng.randrange(min(64, len(f)))] = rng.randrange(256)
        try:
            dbstr.indexes((bytes(files[0]), bytes(files[1]), bytes(files[2])))
        except SpotlightError:
            pass


def test_items_under_unindexed_root_folder():
    got = dict(paths({16: (2, "ls.bin"), 17: (2, "a.txt"), 18: (40, "x")}))
    assert got == {16: "/ls.bin", 17: "/a.txt", 18: "<missing 40>/x"}


def test_missing_map_file_is_an_error_not_a_crash():
    from analizator.contracts.types import FileEntry
    from analizator.plugins.standard.macos_spotlight import scan_spotlight

    head = bytearray(4096)
    head[:4] = b"8tsd"
    src = "/.Spotlight-V100/Store-V2/U/store.db"

    class Fs:
        def stat(self, path):
            raise FileNotFoundError(path)

        def read(self, path, offset, size):
            return bytes(head)[offset:offset + size]

    errors: list[str] = []
    assert list(scan_spotlight(Fs(), [FileEntry(src, 1, "file", 4096)], errors)) == []
    assert errors == [f"{src}: /.Spotlight-V100/Store-V2/U/dbStr-1.map.header"]
