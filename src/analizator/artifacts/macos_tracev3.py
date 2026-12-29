# FILE: src/analizator/artifacts/macos_tracev3.py
"""Unified Logs .tracev3 container (T-016d1): header, catalog, ChunkSets and firehose events.

File = 8-byte aligned chunks (u32 tag, u32 subtag, u64 size): header 0x1000, then catalog
0x600b followed by ChunkSets 0x600d (Apple LZ4 framing) holding firehose 0x6001, oversize
0x6002, statedump 0x6003 and simpledump 0x6004 chunks. Catalog layout per
mandiant/macos-UnifiedLogs (Apache-2.0, src/catalog.rs); header per libyal dtformats.
Messages are not formatted here: FirehoseEntry.fmt points into uuidtext/dsc files (T-016d2).
"""
import struct
import uuid
from collections import Counter
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from analizator.artifacts.lz4block import LZ4Error, decompress_stream
from analizator.artifacts.macos_firehose import Arg, FormatRef, parse_chunk
from analizator.artifacts.macos_timesync import Boot

MAX_CHUNK_BYTES = 64 << 20
READ_BLOCK = 1 << 20
TAG_HEADER, TAG_FIREHOSE, TAG_CATALOG, TAG_CHUNKSET = 0x1000, 0x6001, 0x600B, 0x600D
NS = 1_000_000_000


@dataclass(frozen=True, slots=True)
class Header:
    numer: int
    denom: int
    start_ct: int
    wall_s: int
    tz_minutes: int
    build: str = ""
    hw_model: str = ""
    boot_uuid: str = ""
    logd_pid: int = 0
    tz_path: str = ""

    def to_unix_ns(self, ct: int) -> int:
        return self.wall_s * NS + (ct - self.start_ct) * self.numer // max(self.denom, 1)


@dataclass(frozen=True, slots=True)
class Proc:
    pid: int
    euid: int
    main_uuid: str
    dsc_uuid: str | None
    subsystems: dict[int, tuple[str, str]]
    images: tuple[tuple[str, int, int], ...] = ()  # (uuid, load address, size) for "absolute" formats


@dataclass(frozen=True, slots=True)
class Event:
    time_ns: int
    ct: int
    record: str
    level: str
    pid: int | None
    euid: int | None
    thread: int
    process_uuid: str | None
    dsc_uuid: str | None
    subsystem: str | None
    category: str | None
    fmt: FormatRef
    args: tuple[Arg, ...]
    images: tuple[tuple[str, int, int], ...] = ()


def _cstr(b: bytes) -> str:
    return b.split(b"\x00", 1)[0].decode("utf-8", "backslashreplace")


def _uuid(b: bytes) -> str:
    return str(uuid.UUID(bytes=b)).upper()


def chunks(data: bytes, pos: int = 0) -> Iterator[tuple[int, bytes]]:
    while pos + 16 <= len(data):
        tag, _sub, size = struct.unpack_from("<IIQ", data, pos)
        payload = data[pos + 16:pos + 16 + size]
        if len(payload) != size:
            raise ValueError(f"truncated chunk {tag:#x} at {pos}")
        yield tag, payload
        pos += 16 + size + (-size % 8)


def read_chunks(read: Callable[[int, int], bytes], size: int, warnings: list[str]) -> Iterator[tuple[int, bytes]]:
    """Read each top-level chunk independently, without a whole-file buffer."""
    pos = 0
    while pos < size:
        head = read(pos, min(16, size - pos))
        if len(head) != 16:
            raise OSError(f"incomplete tracev3 chunk header at byte {pos}")
        tag, _, length = struct.unpack("<IIQ", head)
        end = pos + 16 + length
        if end > size:
            raise OSError(f"incomplete tracev3 chunk {tag:#x} at byte {pos}: declared end {end}, file size {size}")
        if tag in (TAG_HEADER, TAG_CATALOG, TAG_CHUNKSET):
            if length > MAX_CHUNK_BYTES:
                warnings.append(f"tracev3 chunk {tag:#x} at bytes {pos}–{end - 1} exceeds the chunk buffer; not decoded")
                # Do not keep a catalog from before a missed catalog.
                yield tag, b""
            else:
                pieces = []
                for off in range(pos + 16, end, READ_BLOCK):
                    count = min(READ_BLOCK, end - off)
                    part = read(off, count)
                    if len(part) != count:
                        raise OSError(f"short tracev3 read at byte {off}: {len(part)} of {count}")
                    pieces.append(part)
                yield tag, b"".join(pieces)
        pos = end + (-length % 8)

def parse_header(payload: bytes) -> Header:
    numer, denom, start_ct, wall, _u1, _u2, tz, _dst, _flags = struct.unpack_from("<IIQiIIiII", payload, 0)
    f: dict[str, object] = {}
    pos = 40
    while pos + 8 <= len(payload):
        tag, size = struct.unpack_from("<II", payload, pos)
        d = payload[pos + 8:pos + 8 + size]
        if tag == 0x6101 and len(d) >= 56:
            f["build"], f["hw_model"] = _cstr(d[8:24]), _cstr(d[24:56])
        elif tag == 0x6102 and len(d) >= 20:
            f["boot_uuid"], f["logd_pid"] = _uuid(d[0:16]), struct.unpack_from("<I", d, 16)[0]
        elif tag == 0x6103:
            f["tz_path"] = _cstr(d)
        pos += 8 + size
    return Header(numer, denom, start_ct, wall, tz, **f)  # type: ignore[arg-type]


def parse_catalog(p: bytes) -> dict[tuple[int, int], Proc]:
    subs_off, proc_off, n_proc = struct.unpack_from("<HHH", p, 0)
    base = 24
    uuids = [_uuid(p[base + i:base + i + 16]) for i in range(0, subs_off - subs_off % 16, 16)]
    strings = p[base + subs_off:base + proc_off]
    procs: dict[tuple[int, int], Proc] = {}
    pos = base + proc_off
    for _ in range(n_proc):
        _i, _u, main_i, dsc_i, first, second, pid, euid, _pers, n_uuid, _u3 = struct.unpack_from("<HHHHQIIIIII", p, pos)
        images = []
        for k in range(n_uuid):
            size, _u, ui, lo, hi = struct.unpack_from("<IIHIH", p, pos + 40 + 16 * k)
            if ui < len(uuids):
                images.append((uuids[ui], lo | (hi << 32), size))
        pos += 40 + 16 * n_uuid
        (n_sub,) = struct.unpack_from("<I", p, pos)
        pos += 8
        subsystems = {}
        for _ in range(n_sub):
            ident, s_off, c_off = struct.unpack_from("<HHH", p, pos)
            subsystems[ident] = (_cstr(strings[s_off:]), _cstr(strings[c_off:]))
            pos += 6
        pos += -(6 * n_sub) % 8
        procs[(first, second)] = Proc(pid, euid, uuids[main_i] if main_i < len(uuids) else "",
                                      uuids[dsc_i] if dsc_i < len(uuids) else None, subsystems, tuple(images))
    return procs


def iter_events(data: bytes, boots: dict[str, Boot] | None = None,
                stats: Counter[str] | None = None) -> Iterator[Event]:
    """Every firehose tracepoint of one tracev3 file, in file order."""
    yield from iter_chunk_events(chunks(data), boots, stats)


def iter_chunk_events(it: Iterator[tuple[int, bytes]], boots: dict[str, Boot] | None = None,
                      stats: Counter[str] | None = None) -> Iterator[Event]:
    stats = stats if stats is not None else Counter()
    first = next(it, None)
    if first is None or first[0] != TAG_HEADER:
        raise ValueError("not a tracev3 file (no header chunk)")
    hdr = parse_header(first[1])
    boot = (boots or {}).get(hdr.boot_uuid)
    clock = boot.to_unix_ns if boot else hdr.to_unix_ns
    procs: dict[tuple[int, int], Proc] = {}
    for tag, payload in it:
        stats[f"chunk_{tag:#x}"] += 1
        if tag == TAG_CATALOG:
            if not payload:
                procs = {}
                continue
            try:
                procs = parse_catalog(payload)
            except (struct.error, IndexError):
                procs = {}
                stats["bad_catalog"] += 1
        elif tag == TAG_CHUNKSET and payload:
            try:
                inner = decompress_stream(payload)
            except LZ4Error as exc:
                stats["bad_chunkset"] += 1
                stats[f"lz4: {exc}"] += 1
                continue
            yield from _chunkset(inner, procs, clock, stats)


def _chunkset(inner: bytes, procs: dict[tuple[int, int], Proc], clock: Callable[[int], int],
              stats: Counter[str]) -> Iterator[Event]:
    try:
        for tag, payload in chunks(inner):
            stats[f"inner_{tag:#x}"] += 1
            if tag != TAG_FIREHOSE:
                continue
            fh = parse_chunk(payload)
            proc = procs.get(fh.proc_id)
            for e in fh.entries:
                sub = proc.subsystems.get(e.subsystem_id) if proc and e.subsystem_id is not None else None
                stats["events"] += 1
                yield Event(clock(e.ct), e.ct, e.record, e.level, proc.pid if proc else None,
                            proc.euid if proc else None, e.thread, proc.main_uuid if proc else None,
                            proc.dsc_uuid if proc else None, sub[0] if sub else None,
                            sub[1] if sub else None, e.fmt, e.args, proc.images if proc else ())
    except (ValueError, struct.error) as exc:
        stats["bad_chunk"] += 1
        stats[f"error: {exc}"[:120]] += 1
