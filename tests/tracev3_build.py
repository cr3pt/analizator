# FILE: tests/tracev3_build.py
"""Builders for synthetic tracev3 / timesync files (layouts as parsed by artifacts/macos_tracev3.py)."""
import struct
import uuid

BOOT = uuid.UUID("11111111-2222-3333-4444-555555555555")
MAIN = uuid.UUID("AAAAAAAA-0000-0000-0000-000000000001")
DSC = uuid.UUID("BBBBBBBB-0000-0000-0000-000000000002")


def chunk(tag: int, payload: bytes, sub: int = 0) -> bytes:
    return struct.pack("<IIQ", tag, sub, len(payload)) + payload + b"\x00" * (-len(payload) % 8)


def header(start_ct: int = 1000, wall_s: int = 1_700_000_000, numer: int = 125, denom: int = 3) -> bytes:
    p = struct.pack("<IIQiIIiII", numer, denom, start_ct, wall_s, 0, 0, -60, 0, 1)
    p += struct.pack("<IIQ", 0x6100, 8, start_ct)
    p += struct.pack("<II", 0x6101, 56) + b"\x00" * 8 + b"25A100".ljust(16, b"\x00") + b"Mac16,1".ljust(32, b"\x00")
    p += struct.pack("<II", 0x6102, 24) + BOOT.bytes + struct.pack("<II", 88, 0)
    p += struct.pack("<II", 0x6103, 48) + b"/var/db/timezone/zoneinfo/Europe/Warsaw".ljust(48, b"\x00")
    return chunk(0x1000, p, 0x11)


def catalog(first: int, second: int, pid: int, euid: int, subsystems: dict[int, tuple[str, str]]) -> bytes:
    uuids = MAIN.bytes + DSC.bytes
    strings, subs = b"", []
    for ident, (s, c) in subsystems.items():
        s_off = len(strings)
        strings += s.encode() + b"\x00"
        c_off = len(strings)
        strings += c.encode() + b"\x00"
        subs.append(struct.pack("<HHH", ident, s_off, c_off))
    strings += b"\x00" * (-len(strings) % 8)
    proc = struct.pack("<HHHHQIIIIII", 0, 0, 0, 1, first, second, pid, euid, 0, 1, 0)
    proc += struct.pack("<IIHIH", 0x100, 0, 0, 0x1000, 0)  # one UUID info entry (16 bytes)
    proc += struct.pack("<II", len(subs), 0) + b"".join(subs) + b"\x00" * (-6 * len(subs) % 8)
    subs_off, proc_off = len(uuids), len(uuids) + len(strings)
    head = struct.pack("<HHHHHHHHQ", subs_off, proc_off, 1, proc_off + len(proc), 0, 0, 0, 0, 0)
    return chunk(0x600B, head + uuids + strings + proc)


def log_entry(thread: int, delta: int, body: bytes, flags: int, fmt_off: int = 0x1234, level: int = 0) -> bytes:
    e = struct.pack("<BBHIQIHH", 4, level, flags, fmt_off, thread, delta & 0xFFFFFFFF, delta >> 32, len(body))
    return e + body + b"\x00" * (-len(body) % 8)


def firehose(first: int, second: int, base_ct: int, entries: bytes,
             private: bytes = b"", voff: int = 0x1000) -> bytes:
    pre = struct.pack("<QIBBH", first, second, 0, 0, 0)
    pre += struct.pack("<HHHH", len(entries) + 16, voff, 0, 0) + struct.pack("<Q", base_ct)
    return chunk(0x6001, pre + entries + private)


def chunkset(inner: bytes, compress: bool = True) -> bytes:
    if compress:
        import lz4.block  # type: ignore[import-untyped]
        comp = lz4.block.compress(inner, store_size=False)
        body = b"bv41" + struct.pack("<II", len(inner), len(comp)) + comp
    else:
        body = b"bv4-" + struct.pack("<I", len(inner)) + inner
    return chunk(0x600D, body + b"bv4$")


def timesync(numer: int, denom: int, boot_ns: int, syncs: list[tuple[int, int]]) -> bytes:
    out = b"\xb0\xbb" + struct.pack("<HI", 48, 0) + BOOT.bytes + struct.pack("<IIqiI", numer, denom, boot_ns, 0, 0)
    for kt, wall in syncs:
        out += b"Ts" + struct.pack("<HIQqiI", 32, 0, kt, wall, 0, 0)
    return out


def uuidtext(ranges: list[tuple[int, bytes]], image_path: str) -> bytes:
    out = struct.pack("<IIII", 0x66778899, 2, 1, len(ranges))
    out += b"".join(struct.pack("<II", start, len(blob)) for start, blob in ranges)
    return out + b"".join(blob for _, blob in ranges) + image_path.encode() + b"\x00"


def dsc(ranges: list[tuple[int, int, bytes]], images: list[tuple[uuid.UUID, str]], version: int = 2) -> bytes:
    """ranges = (offset, uuid index, strings)."""
    rsz, usz = (24, 32) if version >= 2 else (16, 28)
    data_at = 16 + rsz * len(ranges) + usz * len(images)
    blobs, paths = b"", b""
    descs = []
    for off, ui, blob in ranges:
        doff = data_at + len(blobs)
        blobs += blob
        descs.append(struct.pack("<QIIQ", off, doff, len(blob), ui) if version >= 2
                     else struct.pack("<IIII", ui, off, doff, len(blob)))
    path_at = data_at + len(blobs)
    udescs = []
    for u, path in images:
        poff = path_at + len(paths)
        paths += path.encode() + b"\x00"
        udescs.append(struct.pack("<QI16sI", 0, 0, u.bytes, poff) if version >= 2
                      else struct.pack("<II16sI", 0, 0, u.bytes, poff))
    head = b"hcsd" + struct.pack("<HHII", version, 0, len(ranges), len(images))
    return head + b"".join(descs) + b"".join(udescs) + blobs + paths
