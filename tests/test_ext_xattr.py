# FILE: tests/test_ext_xattr.py
"""ext2/3/4 xattr entries: names, padding, ea_inode and hostile offsets (fs/ext_xattr.py)."""
import struct

import pytest

from analizator.fs.ext_xattr import ExtXattrError, ExtXattrs, parse_entries


def entry(index: int, name: bytes, voff: int, size: int, inum: int = 0) -> bytes:
    raw = struct.pack("<BBHIII", len(name), index, voff, inum, size, 0) + name
    return raw + bytes(-len(raw) % 4)


def test_names_values_and_padding():
    block = bytearray(256)
    entries = entry(1, b"xdg.origin.url", 200, 19) + entry(2, b"", 240, 4) + entry(9, b"odd", 0, 0)
    block[32:32 + len(entries)] = entries
    block[200:219] = b"https://example.org"
    block[240:244] = b"\x02\x00\x00\x00"
    assert parse_entries(bytes(block), 32, 0) == {
        "user.xdg.origin.url": b"https://example.org",
        "system.posix_acl_access": b"\x02\x00\x00\x00",
        "index9.odd": b"",
    }


def test_value_in_other_inode_not_followed():
    block = entry(1, b"big", 0, 1 << 30, inum=77) + bytes(8)
    assert parse_entries(block, 0, 0) == {"user.big": b""}


def test_value_outside_block_refused():
    block = entry(1, b"x", 60000, 10) + bytes(8)
    with pytest.raises(ExtXattrError, match="outside"):
        parse_entries(block, 0, 0)


class Src:
    def __init__(self, data: bytes) -> None:
        self.data = data

    def read_at(self, offset: int, size: int) -> bytes:
        return self.data[offset:offset + size]


def test_not_ext_or_bad_geometry():
    with pytest.raises(ExtXattrError, match="superblock"):
        ExtXattrs(Src(bytes(4096)), 0)
    sb = bytearray(4096)
    struct.pack_into("<H", sb, 1024 + 56, 0xEF53)
    struct.pack_into("<I", sb, 1024 + 24, 99)
    with pytest.raises(ExtXattrError, match="block size"):
        ExtXattrs(Src(bytes(sb)), 0)
