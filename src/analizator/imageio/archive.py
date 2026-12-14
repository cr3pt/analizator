# FILE: src/analizator/imageio/archive.py
"""Compressed files and archives given in place of a disk image: recognised by magic.

Analysis commands never decompress on the fly: the examiner unpacks the archive first with
`analizator unpack` (T-048: decoded in the sandboxed worker, written next to the archive with a
manifest of hashes) or Unpack... in the GUI, and opens the unpacked image.
"""

# (magic, offset, name); the first match wins
_MAGICS = (
    (b"\x1f\x8b\x08", 0, "gzip"),
    (b"\xfd7zXZ\x00", 0, "xz"),
    (b"\x28\xb5\x2f\xfd", 0, "zstd"),
    (b"\x04\x22\x4d\x18", 0, "lz4"),
    (b"7z\xbc\xaf\x27\x1c", 0, "7z"),
    (b"Rar!\x1a\x07", 0, "rar"),
    (b"PK\x03\x04", 0, "zip"),
    (b"PK\x05\x06", 0, "zip"),
    (b"PK\x07\x08", 0, "zip"),
    (b"ustar", 257, "tar"),
)
_BZIP2_BLOCKS = (b"\x31\x41\x59\x26\x53\x59", b"\x17\x72\x45\x38\x50\x90")
HEAD_BYTES = 512


class NotADiskImage(ValueError):
    """The file is an archive or a compressed file, not a disk image."""


def archive_format(head: bytes) -> str | None:
    """Archive name from the first HEAD_BYTES bytes of a file, or None."""
    if head[:2] == b"\x1f\x8b" and len(head) > 3 and head[3] & 0xE0:
        return None  # gzip reserved flag bits set: not gzip
    if head[32:36] == b"NXSB":
        return None  # APFS container superblock: its first 8 bytes are a checksum
    if head[:3] == b"BZh" and head[3:4].isdigit() and head[3:4] != b"0" and head[4:10] in _BZIP2_BLOCKS:
        return "bzip2"
    for magic, off, name in _MAGICS:
        if head[off:off + len(magic)] == magic:
            return name
    return None


def not_a_disk_image(path: str, name: str) -> NotADiskImage:
    return NotADiskImage(f"{path} is a {name} archive, not a disk image: decompress it first "
                         f"(analizator unpack, or Unpack... in the GUI) and open the unpacked image")
