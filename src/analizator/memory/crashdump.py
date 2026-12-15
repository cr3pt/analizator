# FILE: src/analizator/memory/crashdump.py
"""Windows crash dumps (MEMORY.DMP, LiveKd, DumpIt .dmp): full (run list) and bitmap/kernel dumps.

Layouts follow _DUMP_HEADER64/_DUMP_HEADER32 and _SUMMARY_DUMP64 as documented by Volatility 3's
crash64.json/crash.json and the MS kernel debugger: 64-bit runs at 0x88, DumpType at 0xF98, page data of
full dumps at 0x2000; bitmap dumps keep a page bitmap after the summary header at 0x2000.
"""
import struct
from typing import Any

from analizator.memory.layer import MAX_RUNS, DumpFormatError, ReadFn, Run
from analizator.timeutil import from_filetime

PAGE = 4096
FULL, KERNEL, BITMAP = 1, 2, 5
DUMP_TYPES = {FULL: "full", KERNEL: "kernel", BITMAP: "bitmap", 4: "triage", 6: "automatic"}
MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C4: "arm"}
MAX_BITMAP_PAGES = 1 << 30  # 4 TiB of RAM, a 128 MiB bitmap


def _common(hdr: bytes, bits: int) -> dict[str, Any]:
    major, minor = struct.unpack_from("<II", hdr, 8)
    if bits == 64:
        dtb, = struct.unpack_from("<Q", hdr, 0x10)
        machine, cpus, bugcheck = struct.unpack_from("<III", hdr, 0x30)
        params = struct.unpack_from("<4Q", hdr, 0x40)
        kdbg, = struct.unpack_from("<Q", hdr, 0x80)
        dump_type, = struct.unpack_from("<I", hdr, 0xF98)
        systime, = struct.unpack_from("<Q", hdr, 0xFA8)
    else:
        dtb, = struct.unpack_from("<I", hdr, 0x10)
        machine, cpus, bugcheck = struct.unpack_from("<III", hdr, 0x20)
        params = struct.unpack_from("<4I", hdr, 0x2C)
        kdbg, = struct.unpack_from("<I", hdr, 0x60)
        dump_type, = struct.unpack_from("<I", hdr, 0xF88)
        systime, = struct.unpack_from("<Q", hdr, 0xFC0)
    return {"bits": bits, "major_version": major, "build": minor, "directory_table_base": f"{dtb:#x}",
            "machine": MACHINES.get(machine, f"{machine:#x}"), "processors": cpus,
            "bugcheck_code": f"{bugcheck:#x}", "bugcheck_parameters": [f"{p:#x}" for p in params],
            "kd_debugger_data_block": f"{kdbg:#x}", "dump_type": DUMP_TYPES.get(dump_type, str(dump_type)),
            "dump_type_code": dump_type, "system_time_ns": from_filetime(systime) if systime else None}


def _run_list(hdr: bytes, bits: int, size: int) -> list[Run]:
    at, fmt = (0x88, "<QQ") if bits == 64 else (0x64, "<II")
    count, = struct.unpack_from("<I", hdr, at)
    first = at + (16 if bits == 64 else 8)
    step = struct.calcsize(fmt)
    if count > (0x2000 - first) // step:
        raise DumpFormatError(f"crash dump: {count} memory runs do not fit the header")
    runs, off = [], 0x2000 if bits == 64 else 0x1000
    for i in range(count):
        base, pages = struct.unpack_from(fmt, hdr, first + i * step)
        runs.append(Run(base * PAGE, off, pages * PAGE))
        off += pages * PAGE
    if off > size:
        raise DumpFormatError(f"crash dump: the run list needs {off} bytes, the file has {size}")
    return runs


def _set_runs(bitmap: bytes, pages: int) -> list[tuple[int, int]]:
    """(first page, page count) of every run of set bits; whole 0x00/0xFF bytes are skipped fast."""
    out: list[tuple[int, int]] = []
    start: int | None = None
    pages = min(pages, len(bitmap) * 8)
    for i, b in enumerate(bitmap):
        if (b == 0xFF and start is not None) or (b == 0 and start is None):
            continue
        for bit in range(min(8, pages - i * 8)):
            on = (b >> bit) & 1
            if on and start is None:
                start = i * 8 + bit
            elif not on and start is not None:
                out.append((start, i * 8 + bit - start))
                start = None
    if start is not None:
        out.append((start, pages - start))
    return out


def _bitmap_runs(read: ReadFn, size: int) -> tuple[list[Run], dict[str, Any]]:
    sh = read(0x2000, 0x38)
    if sh[:4] not in (b"SDMP", b"FDMP") or sh[4:8] != b"DUMP":
        raise DumpFormatError("crash dump: no summary/bitmap header at 0x2000")
    first, _, pages = struct.unpack_from("<QQQ", sh, 0x20)
    if pages > MAX_BITMAP_PAGES or first > size:
        raise DumpFormatError("crash dump: bad bitmap header")
    runs: list[Run] = []
    off = first
    for start, count in _set_runs(read(0x2038, (pages + 7) // 8), pages):
        runs.append(Run(start * PAGE, off, count * PAGE))
        off += count * PAGE
        if len(runs) > MAX_RUNS:
            raise DumpFormatError("crash dump: too many runs in the bitmap")
    if off > size:
        raise DumpFormatError(f"crash dump: the bitmap needs {off} bytes, the file has {size}")
    return runs, {"bitmap_signature": sh[:4].decode(), "bitmap_pages": pages}


def crashdump_runs(read: ReadFn, size: int, bits: int) -> tuple[list[Run], dict[str, Any]]:
    hdr_len = 0x2000 if bits == 64 else 0x1000
    if size < hdr_len:
        raise DumpFormatError("crash dump: shorter than its header")
    hdr = read(0, hdr_len)
    meta = _common(hdr, bits)
    dtype = meta["dump_type_code"]
    if dtype == FULL:
        return _run_list(hdr, bits, size), meta
    if bits == 64 and dtype in (KERNEL, BITMAP):
        runs, extra = _bitmap_runs(read, size)
        return runs, {**meta, **extra}
    raise DumpFormatError(f"crash dump type {meta['dump_type']} ({bits}-bit) is not supported")
