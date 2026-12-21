import struct
from unittest import TestCase

from analizator.artifacts.windows_links import CLSID, Cursor, custom, shell_link
from analizator.artifacts.windows_prefetch import MAX_PF, _unpack, prefetch
from analizator.worker.tasks.fs_scan import scan_artifacts
from tests.test_native_windows import Fs

EPOCH = 116444736000000000


def link():
    name = "zażółć.txt".encode("utf-16-le")
    header = struct.pack("<I16sIIQ", 76, CLSID, 0x88, 32, EPOCH + 1)
    return header.ljust(76, b"\0") + struct.pack("<H", len(name) // 2) + name + bytes(4)


def pf(version=30, metrics=296, first=128, counter=200):
    raw = bytearray(metrics)
    struct.pack_into("<I4sII", raw, 0, version, b"SCCA", 0, metrics)
    raw[16:26] = "A.EXE".encode("utf-16-le")
    struct.pack_into("<I", raw, 84, metrics)
    struct.pack_into("<QQ", raw, first, EPOCH + 2, EPOCH + 1)
    struct.pack_into("<I", raw, counter, 7)
    return bytes(raw)


def mam(raw):
    # All literal symbols have an eight-bit code. Bits start at the MSB of each LE word.
    words = bytearray(raw)
    words[::2], words[1::2] = raw[1::2], raw[::2]
    return b"MAM\x04" + struct.pack("<I", len(raw)) + b"\x88" * 128 + bytes(128) + words + bytes(4)


def compound():
    # Version 3 CFB with directory sector 0, FAT 1 and two regular 4096-byte streams.
    free, end = 0xffffffff, 0xfffffffe
    header = bytearray(512)
    header[:8] = bytes.fromhex("d0cf11e0a1b11ae1")
    struct.pack_into("<5H", header, 24, 62, 3, 0xfffe, 9, 6)
    struct.pack_into("<9I", header, 40, 0, 1, 0, 0, 4096, end, 0, end, 0)
    struct.pack_into("<109I", header, 76, 1, *([free] * 108))
    directory = bytearray(512)

    def entry(i, name, sector, left=free):
        raw = (name + "\0").encode("utf-16-le")
        struct.pack_into("<64sHBBIII", directory, i * 128, raw, len(raw), 2 if i else 5,
                         1, left, free, free if i else 1)
        struct.pack_into("<IQ", directory, i * 128 + 116, sector, 4096 if i else 0)

    entry(0, "Root Entry", end)
    entry(1, "DestList", 2, 2)
    entry(2, "1", 10)
    fat = struct.pack("<128I", end, 0xfffffffd, *range(3, 10), end, *range(11, 18), end, *([free] * 110))
    return bytes(header + directory) + fat + bytes(4096) + link().ljust(4096, b"\0")


class Recent(TestCase):
    def test_worker(self):
        class Volume(Fs):
            def walk(self):
                return (self.stat(path) for path in self.files)

        tasks = struct.pack("<5I", 2, 1, 0, 2, 1) + CLSID + link() + struct.pack("<I", 0xbabffbab)
        fs = Volume({"bad.lnk": link()[:-1], "app.PF": mam(pf()), "a.LNK": link(),
                     "abc.customDestinations-ms": tasks, "def.automaticDestinations-ms": compound()})
        errors = []
        run, shortcut, task, auto = list(scan_artifacts(fs, {"detectors": ["winactivity"]}, errors))
        self.assertEqual(len(errors), 1)
        self.assertIn("bad.lnk", errors[0])
        self.assertEqual((run.kind, run.timestamp_ns, run.data["previous_runs_ns"]), ("prefetch", 200, [100]))
        self.assertEqual(shortcut.kind, "lnk")
        for record in (shortcut, task, auto):
            self.assertEqual(record.data["relative_path"], "zażółć.txt")
            self.assertEqual(record.data["target_created_ns"], 100)
            self.assertIsNone(record.timestamp_ns)
        self.assertEqual((task.kind, task.data["offset"]), ("jump_list_link", 36))
        self.assertEqual((auto.data["app_id"], auto.data["stream"]), ("def", "1"))

    def test_layouts(self):
        for args in [(17, 152, 120, 144), (23, 240, 128, 152), (26, 304, 128, 208),
                     (30, 304, 128, 208), (30, 296, 128, 200), (31, 296, 128, 200)]:
            data = prefetch(pf(*args))
            self.assertEqual((data["run_count"], data["last_run_ns"], data["executable"]), (7, 200, "A.EXE"))
            self.assertEqual(data["previous_runs_ns"], [100] if args[0] >= 26 else [])

    def test_overlapping_matches(self):
        bits = "001000001" + "100000000" * 28 + "0" * 48
        words = b"".join(struct.pack("<H", int(bits[i:i+16], 2)) for i in range(0, len(bits)-15, 16))
        self.assertEqual(_unpack(Cursor(b"\x99" * 256 + words), 85), b"A" * 85)

    def test_corruption(self):
        for raw in [pf()[:-1], pf(99), mam(pf())[:-8], b"MAM\x04" + struct.pack("<I", MAX_PF + 1),
                    b"MAM\x04" + struct.pack("<I", 296) + bytes(260)]:
            with self.assertRaises(ValueError):
                prefetch(raw)
        with self.assertRaises(ValueError):
            shell_link(Cursor(link()[:76] + b"\xff\xff"))
        with self.assertRaises(ValueError):
            list(custom(struct.pack("<5I", 2, 1, 0, 2, 4097)))
