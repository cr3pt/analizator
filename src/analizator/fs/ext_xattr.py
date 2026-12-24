# FILE: src/analizator/fs/ext_xattr.py
"""Extended attributes of ext2/3/4 inodes, parsed from the image (pytsk3 does not expose them).

Per the kernel's Documentation/filesystems/ext4 ("Extended Attributes"): entries live inside the
inode after i_extra_isize (magic 0xEA020000) and in one external block (i_file_acl, same magic,
32-byte header). Entry: name_len u8, name_index u8, value_offs u16, value_inum u32, value_size u32,
hash u32, name. Values in separate inodes (ea_inode) are reported as unreadable, not followed.
Every offset is bounds-checked: the image is hostile.
"""
import struct
from typing import TYPE_CHECKING

from analizator.fs.export_xattr import ExportXattr

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

MAGIC = 0xEA020000
EXT_MAGIC = 0xEF53
INCOMPAT_64BIT = 0x80
PREFIX = {1: "user.", 2: "system.posix_acl_access", 3: "system.posix_acl_default", 4: "trusted.",
          6: "security.", 7: "system.", 8: "system.richacl"}
_ENTRY = struct.Struct("<BBHIII")


class ExtXattrError(ValueError):
    pass


def parse_entries(buf: bytes, start: int, base: int) -> dict[str, bytes]:
    """Legacy preview of entries; external-value inodes are represented by empty bytes."""
    return {k: v.value or b"" for k, v in _export_entries(buf, start, base).items()}


def _export_entries(buf: bytes, start: int, base: int) -> dict[str, ExportXattr]:
    out: dict[str, ExportXattr] = {}
    pos = start
    while pos + _ENTRY.size <= len(buf) and buf[pos:pos + 4] != bytes(4):
        name_len, index, voff, vinum, vsize, _ = _ENTRY.unpack_from(buf, pos)
        name = buf[pos + 16:pos + 16 + name_len].decode("utf-8", "backslashreplace")
        key = PREFIX.get(index, f"index{index}.") + name
        if vinum:
            out[key] = ExportXattr(key, vsize, None, "external xattr value inode is not supported")
        elif base + voff + vsize > len(buf):
            raise ExtXattrError(f"xattr {key!r} value outside its block")
        else:
            out[key] = ExportXattr(key, vsize, buf[base + voff:base + voff + vsize])
        pos += (16 + name_len + 3) & ~3
    return out


class ExtXattrs:
    def __init__(self, src: ImageSource, fs_offset: int) -> None:
        self._src, self._base = src, fs_offset
        sb = src.read_at(fs_offset + 1024, 1024)
        if len(sb) < 1024 or struct.unpack_from("<H", sb, 56)[0] != EXT_MAGIC:
            raise ExtXattrError("no ext superblock")
        log_bs, = struct.unpack_from("<I", sb, 24)
        if log_bs > 6:
            raise ExtXattrError("bad ext block size")
        self._bs = 1024 << log_bs
        self._first, = struct.unpack_from("<I", sb, 20)
        self._ipg, = struct.unpack_from("<I", sb, 40)
        rev, = struct.unpack_from("<I", sb, 76)
        self._isize = struct.unpack_from("<H", sb, 88)[0] if rev >= 1 else 128
        incompat, = struct.unpack_from("<I", sb, 96)
        desc = struct.unpack_from("<H", sb, 254)[0] if incompat & INCOMPAT_64BIT else 32
        self._desc = desc if desc >= 32 else 32
        if not self._ipg or not 128 <= self._isize <= self._bs or self._isize & (self._isize - 1):
            raise ExtXattrError("bad ext inode geometry")

    def _read(self, offset: int, size: int) -> bytes:
        data = self._src.read_at(self._base + offset, size)
        if len(data) != size:
            raise ExtXattrError("ext structure outside the image")
        return data

    def _inode(self, ino: int) -> bytes:
        if ino < 1:
            raise ExtXattrError("bad inode number")
        group, index = divmod(ino - 1, self._ipg)
        gd = self._read((self._first + 1) * self._bs + group * self._desc, self._desc)
        table, = struct.unpack_from("<I", gd, 8)
        if self._desc >= 64:
            table |= struct.unpack_from("<I", gd, 0x28)[0] << 32
        return self._read(table * self._bs + index * self._isize, self._isize)

    def read(self, ino: int) -> dict[str, bytes]:
        return {k: v.value or b"" for k, v in self.for_export(ino).items()}

    def for_export(self, ino: int) -> dict[str, ExportXattr]:
        raw = self._inode(ino)
        out: dict[str, ExportXattr] = {}
        if self._isize > 128:
            extra, = struct.unpack_from("<H", raw, 128)
            start = 128 + extra
            if start + 4 <= len(raw) and struct.unpack_from("<I", raw, start)[0] == MAGIC:
                out.update(_export_entries(raw, start + 4, start + 4))
        acl = struct.unpack_from("<I", raw, 0x68)[0] | struct.unpack_from("<H", raw, 0x76)[0] << 32
        if acl:
            block = self._read(acl * self._bs, self._bs)
            if struct.unpack_from("<I", block, 0)[0] != MAGIC:
                raise ExtXattrError(f"inode {ino}: xattr block {acl} has no magic")
            out.update(_export_entries(block, 32, 0))
        return out
