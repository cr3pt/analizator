# FILE: src/analizator/plugins/standard/windows_minidump.py
"""Detector `minidump` (T-059g): process minidumps (MDMP) on a filesystem, e.g. WER LocalDumps,
procdump output or an attacker's LSASS dump (rundll32 comsvcs.dll MiniDump, Task Manager). LSASS dumps
(lsasrv.dll among the modules, or "lsass" in the file name) are high severity, T1003.001."""
import struct
from collections.abc import Iterable, Iterator

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.memory.layer import DumpFormatError
from analizator.memory.minidump import MAGIC, parse

MODULE = "windows.minidump"
SHOWN_MODULES = 64


def minidump_artifact(fs: FileSystem, e: FileEntry) -> Artifact:
    def read(offset: int, n: int) -> bytes:
        if offset < 0 or offset + n > e.size:
            raise DumpFormatError(f"minidump ends before {offset + n:#x}")
        data = fs.read(e.path, offset, n)
        if len(data) != n:
            raise DumpFormatError(f"short read at {offset:#x}")
        return data

    runs, meta = parse(read, e.size)
    lsass = bool(meta["lsass"]) or "lsass" in e.path.rsplit("/", 1)[-1].lower()
    mods = meta.pop("module_list")
    data = {"severity": "high" if lsass else "low", **{k: v for k, v in meta.items() if k != "dump_time_ns"},
            "lsass": lsass, "memory_ranges": len(runs), "memory_bytes": sum(r.length for r in runs),
            "module_names": [m["name"] for m in mods[:SHOWN_MODULES]]}
    return Artifact(MODULE, "minidump", e.path, meta.get("dump_time_ns") or e.mtime_ns, data,
                    ("T1003.001",) if lsass else ())


def scan_minidump(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or e.size < 32:
            continue
        try:
            if fs.read(e.path, 0, 4) != MAGIC:
                continue
            yield minidump_artifact(fs, e)
        except (OSError, DumpFormatError, ValueError, struct.error) as exc:
            errors.append(f"{e.path}: minidump: {exc}")
