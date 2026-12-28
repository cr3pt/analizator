# FILE: tests/test_artifacts_dsstore.py
import struct

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_dsstore import DsStoreError, parse, scan_dsstore


def rec(name: str, kind: bytes = b"bool", value: bytes = b"\x01") -> bytes:
    raw = name.encode("utf-16-be")
    body = {b"blob": struct.pack(">I", len(value)) + value,
            b"ustr": struct.pack(">I", len(value) // 2) + value}.get(kind, value)
    return struct.pack(">I", len(name)) + raw + b"Iloc" + kind + body


def build(nodes: dict[int, bytes], root: int, toc_target: int | None = None) -> bytes:
    """Buddy file: block 0 = DSDB master, blocks 1.. = B-tree nodes (index = block number)."""
    blocks = {0: struct.pack(">5I", root, 1, 1, len(nodes), 4096), **nodes}
    data = bytearray(0x20)  # B starts with the 32-byte header
    addrs = []
    for i in range(max(blocks) + 1):
        off = len(data)
        payload = blocks.get(i, b"")
        size = 32
        while size < max(len(payload), 32):
            size *= 2
        data += payload + bytes(size - len(payload))
        addrs.append(off | (size.bit_length() - 1))
    rootoff = len(data)
    data += struct.pack(">II", len(addrs), 0) + b"".join(struct.pack(">I", a) for a in addrs)
    data += bytes(4 * (256 - len(addrs)))
    data += struct.pack(">I", 1) + b"\x04DSDB" + struct.pack(">I", 0 if toc_target is None else toc_target)
    data[0:16] = b"Bud1" + struct.pack(">III", rootoff, 0x800, rootoff)
    return b"\x00\x00\x00\x01" + bytes(data)


def leaf(*records: bytes) -> bytes:
    return struct.pack(">II", 0, len(records)) + b"".join(records)


def test_leaf_with_all_value_types():
    node = leaf(rec("a.txt"), rec("a.txt", b"long", bytes(4)), rec("b.pdf", b"blob", b"xyz"),
                rec("żółw", b"ustr", "hi".encode("utf-16-be")), rec("c", b"dutc", bytes(8)))
    assert parse(build({1: node}, 1)) == ["a.txt", "b.pdf", "żółw", "c"]


def test_internal_node_order():
    internal = struct.pack(">II", 3, 1) + struct.pack(">I", 2) + rec("m")
    tree = build({1: internal, 2: leaf(rec("a")), 3: leaf(rec("z"))}, 1)
    assert parse(tree) == ["a", "m", "z"]


@pytest.mark.parametrize("data", [
    b"", b"\x00\x00\x00\x01Bud2" + bytes(64),
    build({1: leaf(rec("a", b"xxxx"))}, 1),                          # unknown type
    build({1: struct.pack(">II", 1, 1) + struct.pack(">I", 1) + rec("m")}, 1),  # cycle
    build({1: leaf(rec("a"))}, 9),                                  # bad root block
    build({1: struct.pack(">II", 0, 5) + rec("a")}, 1),             # count beyond data
])
def test_malformed_files_raise(data):
    with pytest.raises(DsStoreError):
        parse(data)


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]

    def stat(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)


def test_scan_flags_names_missing_from_folder():
    ds = build({1: leaf(rec("kept.txt"), rec("gone.dmg"), rec("../x"))}, 1)
    fs = FakeFs({"/Users/a/Downloads/.DS_Store": ds, "/Users/a/Downloads/kept.txt": b"", "/bad/.DS_Store": b"x"})
    entries = [FileEntry(p, 1, "file", len(d), True, 5) for p, d in fs.files.items()]
    errors: list[str] = []
    arts = list(scan_dsstore(fs, entries, errors))
    assert [(a.data["name"], a.data["present"]) for a in arts] == [("kept.txt", True), ("gone.dmg", False)]
    assert arts[0].data["folder"] == "/Users/a/Downloads" and len(errors) == 1


def test_mutated_files_only_raise_dsstore_error():
    import random

    good = build({1: struct.pack(">II", 3, 1) + struct.pack(">I", 2) + rec("m"),
                  2: leaf(rec("a"), rec("b", b"blob", b"q")), 3: leaf(rec("z"))}, 1)
    rng = random.Random(1234)
    for _ in range(2000):
        data = bytearray(good)
        for _ in range(rng.randint(1, 8)):
            data[rng.randrange(len(data))] = rng.randrange(256)
        try:
            parse(bytes(data))
        except DsStoreError:
            pass
