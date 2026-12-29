# FILE: src/analizator/plugins/standard/windows_minidump.py
"""Detector `minidump` (T-059g): process minidumps (MDMP) on a filesystem, e.g. WER LocalDumps,
procdump output or an attacker's LSASS dump (rundll32 comsvcs.dll MiniDump, Task Manager). LSASS dumps
(lsasrv.dll among the modules, or "lsass" in the file name) are high severity, T1003.001."""
import struct
from collections.abc import Iterable, Iterator
from typing import Any

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.memory.layer import DumpFormatError
from analizator.memory.minidump import MAGIC, parse

MODULE = "windows.minidump"
SHOWN_MODULES = 64


def minidump_artifact(fs: FileSystem, e: FileEntry, *, header: bytes = b"") -> Artifact:
    def read(offset: int, n: int) -> bytes:
        if offset < 0 or offset + n > e.size:
            raise DumpFormatError(f"minidump ends before {offset + n:#x}")
        data = header[:n] if offset == 0 and n <= len(header) else fs.read(e.path, offset, n)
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


def classify(fs: FileSystem, e: FileEntry, header: bytes, errors: list[str]) -> Iterator[Artifact]:
    if len(header) >= 4 and header.startswith(MAGIC):
        try:
            yield minidump_artifact(fs, e, header=header)
        except (OSError, DumpFormatError, ValueError, struct.error) as exc:
            errors.append(f"{e.path}: minidump: {exc}")


def scan_minidump(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
                  trace: Any = None) -> Iterator[Artifact]:
    read_header = getattr(fs, "read_header", None)
    for e in entries:
        if e.kind != "file" or not e.allocated or e.size < 32:
            continue
        if trace is not None:
            trace.record(e, detector="minidump", state="assigned")
        try:
            head = read_header(e, 32) if read_header else fs.read(e.path, 0, 32)
            if len(head) != 32:
                raise OSError(f"header read: expected 32 bytes, got {len(head)}")
        except (OSError, ValueError, struct.error) as exc:
            errors.append(f"{e.path}: minidump: {exc}")
            if trace is not None:
                trace.record(e, detector="minidump", state="failed", reason="read")
            continue
        before = len(errors)
        yield from classify(fs, e, head, errors)
        if trace is not None:
            state = "failed" if len(errors) != before else "checked" if head.startswith(MAGIC) else "skipped"
            trace.record(e, detector="minidump", state=state,
                         reason="parser_warning" if state == "failed" else "not_minidump" if state == "skipped" else None)
