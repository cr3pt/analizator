"""E01 errors during reads of redundant FVE metadata and EWF1 end markers."""
import struct
import unittest
import zlib
from types import SimpleNamespace
from unittest.mock import Mock

from analizator.fs.bitlocker_meta import FVE_SIG, read
from analizator.imageio.ewf import EwfReadError, _terminal_section


def source(copies):
    head = bytearray(512)
    head[3:11] = FVE_SIG
    struct.pack_into("<3Q", head, 176, 4096, 8192, 12288)
    block = bytearray(128)
    block[:8] = FVE_SIG
    struct.pack_into("<HH", block, 8, 8, 2)
    struct.pack_into("<I", block, 64, 64)
    crc = zlib.crc32(block)

    def fetch(offset, size):
        if not offset:
            return bytes(head)
        mode = copies[offset]
        if mode == "fail":
            raise EwfReadError(f"EWF read failed at offset {offset}")
        validation = struct.pack("<HHI", 8, 1, crc if mode == "ok" else crc ^ 1)
        return (bytes(block) + validation.ljust(512, b"\0"))[:size]

    return SimpleNamespace(read_at=Mock(side_effect=fetch))


class Copies(unittest.TestCase):
    def test_skip_unreadable_copy_and_stop_at_first_valid_crc(self):
        for copies in ({4096: "ok"}, {4096: "fail", 8192: "ok"},
                       {4096: "bad", 8192: "fail", 12288: "ok"}):
            self.assertTrue(read(source(copies)).crc_ok)

    def test_preserve_first_io_error_if_no_valid_copy(self):
        with self.assertRaisesRegex(EwfReadError, "offset 4096"):
            read(source({4096: "fail", 8192: "bad", 12288: "fail"}))

    def test_preserve_flagged_fallback_without_io_errors(self):
        self.assertFalse(read(source(dict.fromkeys((4096, 8192, 12288), "bad"))).crc_ok)

    def test_end_marker_above_four_gib(self):
        offset = 5_770_000_000 - 76
        for tag in (b"next", b"done"):
            desc = struct.pack("<16sQQ40x", tag, offset, 76)
            blob = SimpleNamespace(size=offset + 76, pread=Mock(return_value=desc + struct.pack("<I", zlib.adler32(desc))))
            self.assertEqual(_terminal_section(blob), tag.decode())
            blob.pread.assert_called_once_with(76, offset)
            blob.pread.return_value = desc + bytes(4)
            self.assertEqual(_terminal_section(blob), "unknown")
