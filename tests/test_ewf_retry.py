"""Simulate an unaligned pyewf failure above 4 GiB without allocating a disk image."""
import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from analizator.imageio.ewf import EwfImage

OFFSET = 5050945536
CHUNK = 32768


def data(start, size):
    return bytes(i % 251 for i in range(start, start + size))


class Handle:
    def __init__(self, fail):
        self.fail = fail
        self.closed = False
        self.calls = []

    def open_file_objects(self, files, mode):
        self.files = files

    def get_media_size(self):
        return OFFSET + 80000

    def get_bytes_per_sector(self):
        return 512

    def seek_offset(self, offset, whence):
        self.pos = offset

    def read_buffer(self, size):
        self.calls.append((self.pos, size))
        if self.fail == "empty":
            return b""
        if self.fail:
            raise OSError("pyewf_handle_read_buffer: unable to read data")
        block = data(self.pos, size)
        self.pos += size
        return block

    def close(self):
        self.closed = True


class Retry(unittest.TestCase):
    def test_seek_reopens_and_reads_aligned_chunks(self):
        first, fresh = Handle(True), Handle(False)
        ewf = SimpleNamespace(handle=Mock(side_effect=[first, fresh]))
        with EwfImage([SimpleNamespace(size=0)] * 2, ewf=ewf) as img:
            self.assertEqual(img.read_at(OFFSET, 50000), data(OFFSET, 50000))
            self.assertTrue(first.closed)
            self.assertIsNot(first.files[0], fresh.files[0])
            self.assertTrue(all(off % CHUNK == 0 and n == CHUNK for off, n in fresh.calls))
            self.assertEqual(img.read_at(OFFSET + 79997, 512), data(OFFSET + 79997, 3))
        self.assertTrue(fresh.closed)

    def test_permanent_error_never_returns_zeros_or_partial_data(self):
        for failure in (True, "empty"):
            handles = [Handle(failure), Handle(failure)]
            ewf = SimpleNamespace(handle=Mock(side_effect=handles))
            with EwfImage([SimpleNamespace(size=0)], ewf=ewf) as img:
                with self.assertRaisesRegex(RuntimeError, r"EWF read failed at offset 5050945536"):
                    img.read_at(OFFSET, 512)
            self.assertEqual(ewf.handle.call_count, 2)
            self.assertTrue(all(h.closed for h in handles))
