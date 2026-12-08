# FILE: tests/journal_build.py
"""Minimal systemd journal writer for tests (uncompressed or ZSTD/XZ DATA, regular or compact)."""
import lzma
import struct

HSIZE = 272


def _align(b: bytes) -> bytes:
    return b + bytes(-len(b) % 8)


def build(entries, compact=False, compress=None):
    """entries: list of (realtime_us, {field: bytes}). Returns journal bytes."""
    body = bytearray()
    data_off: dict[bytes, int] = {}

    def add(obj: bytes) -> int:
        off = HSIZE + len(body)
        body.extend(_align(obj))
        return off

    tail = 0
    for seq, (rt, fields) in enumerate(entries, 1):
        items = []
        for k, v in fields.items():
            payload = k.encode() + b"=" + v
            if payload not in data_off:
                flags = 0
                if compress == "xz":
                    payload, flags = lzma.compress(payload), 1
                elif compress == "zstd":
                    from compression import zstd
                    payload, flags = zstd.compress(payload), 4
                extra = bytes(8) if compact else b""
                obj_size = 16 + 48 + len(extra) + len(payload)
                obj = struct.pack("<BB6xQ", 1, flags, obj_size) + bytes(48) + extra + payload
                data_off[k.encode() + b"=" + v] = tail = add(obj)
            items.append(data_off[k.encode() + b"=" + v])
        it = b"".join(struct.pack("<I", o) if compact else struct.pack("<QQ", o, 0) for o in items)
        size = 64 + len(it)
        tail = add(struct.pack("<BB6xQ", 3, 0, size) + struct.pack("<QQQ", seq, rt, 7) + bytes(range(16))
                   + bytes(8) + it)
    flags = (16 if compact else 0) | {None: 0, "xz": 1, "zstd": 8}[compress]
    h = bytearray(HSIZE)
    h[:8] = b"LPKSHHRH"
    struct.pack_into("<II", h, 8, 0, flags)
    struct.pack_into("<QQ", h, 88, HSIZE, len(body))
    struct.pack_into("<QQQ", h, 136, tail, 0, len(entries))
    return bytes(h) + bytes(body)
