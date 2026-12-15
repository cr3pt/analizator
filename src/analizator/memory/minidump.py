# FILE: src/analizator/memory/minidump.py
"""Process minidumps (T-059g): MDMP files from procdump, Task Manager, comsvcs.dll MiniDump, dbghelp.
Streams read: SystemInfo (7), MiscInfo (15: pid, process create time), ModuleList (4), ThreadList (3),
MemoryList (5) and Memory64List (9: the captured virtual memory ranges). A dump whose modules include
lsasrv.dll is an LSASS memory dump: credential material (ATT&CK T1003.001)."""
import struct
from typing import Any

from analizator.memory.layer import MAX_RUNS, DumpFormatError, ReadFn, Run
from analizator.timeutil import from_unix_s

MAGIC = b"MDMP"
MAX_STREAMS = 4096
MAX_MODULES = 8192
MODULE_SIZE = 108
ARCH = {0: "x86", 5: "arm", 6: "ia64", 9: "x64", 12: "arm64"}
LSASS_MODULES = frozenset({"lsasrv.dll", "msv1_0.dll", "kerberos.dll", "wdigest.dll"})


def _string(read: ReadFn, size: int, rva: int) -> str:
    if not 0 < rva <= size - 4:
        return ""
    n, = struct.unpack("<I", read(rva, 4))
    n = min(n, 2048, size - rva - 4)
    return read(rva + 4, n - n % 2).decode("utf-16-le", "replace")


def _directory(read: ReadFn, size: int) -> dict[int, tuple[int, int]]:
    hdr = read(0, 32)
    if hdr[:4] != MAGIC:
        raise DumpFormatError("not a minidump")
    count, rva = struct.unpack_from("<II", hdr, 8)
    if count > MAX_STREAMS or rva + 12 * count > size:
        raise DumpFormatError("minidump: bad stream directory")
    out: dict[int, tuple[int, int]] = {}
    raw = read(rva, 12 * count)
    for i in range(count):
        stype, dsize, drva = struct.unpack_from("<III", raw, 12 * i)
        if stype and drva + dsize <= size:
            out.setdefault(stype, (drva, dsize))
    return out


def _modules(read: ReadFn, size: int, loc: tuple[int, int]) -> list[dict[str, Any]]:
    rva, dsize = loc
    n, = struct.unpack("<I", read(rva, 4))
    n = min(n, MAX_MODULES, max(dsize - 4, 0) // MODULE_SIZE)
    raw = read(rva + 4, n * MODULE_SIZE)
    out = []
    for i in range(n):
        base, img_size, _, stamp, name_rva = struct.unpack_from("<QIIII", raw, i * MODULE_SIZE)
        out.append({"name": _string(read, size, name_rva)[:512], "base": f"{base:#x}", "size": img_size,
                    "timestamp": stamp, "key": f"{stamp:08X}{img_size:x}"})
    return out


def _system(read: ReadFn, loc: tuple[int, int]) -> dict[str, Any]:
    arch, _, _, cpus, product, major, minor, build = struct.unpack("<HHHBBIII", read(loc[0], 20))
    return {"arch": ARCH.get(arch, str(arch)), "processors": cpus, "product_type": product,
            "os_version": f"{major}.{minor}.{build}"}


def _misc(read: ReadFn, loc: tuple[int, int]) -> dict[str, Any]:
    if loc[1] < 24:
        return {}
    _, flags, pid, created = struct.unpack("<IIII", read(loc[0], 16))
    out: dict[str, Any] = {}
    if flags & 1:
        out["pid"] = pid
    if flags & 2 and created:
        out["process_create_time_ns"] = from_unix_s(created)
    return out


def _memory64(read: ReadFn, size: int, loc: tuple[int, int]) -> list[Run]:
    n, base = struct.unpack("<QQ", read(loc[0], 16))
    n = min(n, MAX_RUNS, max(loc[1] - 16, 0) // 16)
    raw, runs, off = read(loc[0] + 16, 16 * n), [], base
    for i in range(n):
        start, length = struct.unpack_from("<QQ", raw, 16 * i)
        if off + length > size:
            break
        runs.append(Run(start, off, length))
        off += length
    return runs


def _memory32(read: ReadFn, loc: tuple[int, int]) -> list[Run]:
    n, = struct.unpack("<I", read(loc[0], 4))
    n = min(n, MAX_RUNS, max(loc[1] - 4, 0) // 16)
    raw = read(loc[0] + 4, 16 * n)
    return [Run(start, rva, length) for start, length, rva in
            (struct.unpack_from("<QII", raw, 16 * i) for i in range(n))]


def parse(read: ReadFn, size: int) -> tuple[list[Run], dict[str, Any]]:
    """(virtual memory runs, metadata). Runs may be empty (dumps without memory)."""
    streams = _directory(read, size)
    stamp, = struct.unpack("<I", read(20, 4))
    meta: dict[str, Any] = {"addresses": "virtual", "streams": sorted(streams)[:64],
                            "dump_time_ns": from_unix_s(stamp) if stamp else None}
    if 7 in streams:
        meta.update(_system(read, streams[7]))
    if 15 in streams:
        meta.update(_misc(read, streams[15]))
    mods = _modules(read, size, streams[4]) if 4 in streams else []
    meta["modules"] = len(mods)
    meta["module_list"] = mods[:512]
    if mods:
        meta["main_module"] = mods[0]["name"]
    if 3 in streams:
        meta["threads"] = struct.unpack("<I", read(streams[3][0], 4))[0]
    names = {m["name"].replace("/", "\\").rsplit("\\", 1)[-1].lower() for m in mods}
    meta["lsass"] = "lsasrv.dll" in names or str(meta.get("main_module", "")).lower().endswith("\\lsass.exe")
    runs = _memory64(read, size, streams[9]) if 9 in streams else \
        _memory32(read, streams[5]) if 5 in streams else []
    return runs, meta
