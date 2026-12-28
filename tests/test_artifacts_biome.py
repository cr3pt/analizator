# FILE: tests/test_artifacts_biome.py
import random
import struct
import zlib

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.macos_biome import (
    SegbError,
    proto_strings,
    scan_biome,
    segb1,
    segb2,
    version,
)
from analizator.timeutil import from_cocoa

APP = "/Users/anna/Library/Biome/streams/restricted/App.InFocus/local/724000000000000"
WEB = "/private/var/db/biome/streams/public/Safari.History/local/1"


def pb_str(field, s):
    raw = s.encode()
    return bytes([(field << 3) | 2, len(raw)]) + raw


def payload(bundle):
    inner = pb_str(1, bundle) + bytes([2 << 3]) + b"\x05"
    return pb_str(3, "event") + bytes([(4 << 3) | 2, len(inner)]) + inner


def v1(records):
    body = bytearray(56)
    for state, t, data in records:
        body += struct.pack("<iiddIi", len(data), state, t, t + 1, zlib.crc32(data), 0) + data
        body += bytes(-len(body) % 8)
    struct.pack_into("<I", body, 0, len(body))
    body[52:56] = b"SEGB"
    return bytes(body) + bytes(64)  # preallocated zero tail


def v2(records):
    out, trailer = bytearray(b"SEGB" + struct.pack("<id", len(records), 700000000.0) + bytes(16)), b""
    for state, t, data in records:
        out += struct.pack("<Ii", zlib.crc32(data), 0) + data
        trailer += struct.pack("<iid", len(out) - 32, state, t)
        out += bytes(-len(out) % 4)
    return bytes(out) + trailer


class FakeFs:
    def __init__(self, files):
        self.files = files

    def read(self, path, offset, size):
        return self.files[path][offset : offset + size]


def run(files):
    entries = [FileEntry(p, i, "file", len(b)) for i, (p, b) in enumerate(files.items())]
    errors: list[str] = []
    return list(scan_biome(FakeFs(files), entries, errors)), errors


def test_v1_and_v2_records_states_and_strings():
    a = v1([(1, 700000100.0, payload("com.evil.app")), (3, 700000200.0, payload("com.apple.Safari"))])
    b = v2([(1, 700000300.0, payload("https://x.example/")), (4, 0.0, b""), (3, 700000400.0, b"\xff\xfe")])
    assert version(a) == 1 and version(b) == 2
    arts, errors = run({APP: a, WEB: b, "/Users/x/Library/Biome/streams/public/X/local/tomb": b"junk" * 10})
    assert errors == []
    app = [x for x in arts if x.source_path == APP]
    assert [(x.data["state"], x.data["strings"], x.data["crc_ok"]) for x in app] == [
        ("written", ["event", "com.evil.app"], True), ("deleted", ["event", "com.apple.Safari"], True)]
    assert app[0].timestamp_ns == from_cocoa(700000100.0) and app[0].data["stream"] == "App.InFocus"
    web = [x for x in arts if x.source_path == WEB]
    assert [x.data["state"] for x in web] == ["written", "deleted"] and web[0].data["strings"][1] == "https://x.example/"
    assert web[0].data["scope"] == "public" and web[1].data["strings"] == []


def test_corrupt_and_crc_mismatch():
    bad = bytearray(v1([(1, 1.0, payload("a.b"))]))
    bad[56 + 32] ^= 0xFF
    arts, _ = run({APP: bytes(bad)})
    assert arts[0].data["crc_ok"] is False
    with pytest.raises(SegbError):
        head = bytearray(56)
        head[52:56] = b"SEGB"
        struct.pack_into("<I", head, 0, 56 + 40)
        list(segb1(bytes(head) + struct.pack("<iiddIi", 999, 1, 0, 0, 0, 0) + bytes(8)))
    with pytest.raises(SegbError):
        list(segb2(b"SEGB" + struct.pack("<i", 10**6) + bytes(40)))
    assert proto_strings(b"", []) is False


def test_mutation_fuzz():
    rng = random.Random(9)
    bases = [v1([(1, 7e8, payload(f"com.x{i}")) for i in range(10)]), v2([(1, 7e8, payload(f"b{i}")) for i in range(10)])]
    for _ in range(2000):
        for base in bases:
            data = bytearray(base)
            for _ in range(rng.randint(1, 8)):
                data[rng.randrange(len(data))] = rng.randrange(256)
            run({APP: bytes(data)})
