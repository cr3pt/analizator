# FILE: src/analizator/memory/dump.py
"""open_dump(): detect the format of a memory dump and build its physical layer (worker side)."""
import struct
from dataclasses import dataclass, field
from typing import Any

from analizator.memory.crashdump import crashdump_runs
from analizator.memory.formats import HEAD, UNSUPPORTED, detect
from analizator.memory.layer import DumpFormatError, PhysicalLayer, ReadFn, Run
from analizator.memory.lime_elf import elf_runs, lime_runs
from analizator.memory.minidump import parse as minidump_runs

PAGE = 4096


class UnsupportedDump(DumpFormatError):
    def __init__(self, kind: str) -> None:
        super().__init__(f"{kind}: {UNSUPPORTED[kind]}")
        self.kind = kind


@dataclass(slots=True)
class Dump:
    kind: str
    size: int
    layer: PhysicalLayer
    meta: dict[str, Any] = field(default_factory=dict)
    warnings: list[str] = field(default_factory=list)

    def summary(self) -> dict[str, Any]:
        runs = self.layer.runs
        return {"format": self.kind, "file_size": self.size, "runs": len(runs), "mapped_bytes": self.layer.mapped,
                "max_address": self.layer.max_address, "meta": self.meta, "warnings": self.warnings[:64],
                "first_runs": [[r.phys, r.file_offset, r.length] for r in runs[:64]]}


def _checked(read: ReadFn, size: int) -> ReadFn:
    def rd(offset: int, n: int) -> bytes:
        if offset < 0 or offset + n > size:
            raise DumpFormatError(f"the dump ends before offset {offset + n:#x} (truncated?)")
        data = read(offset, n)
        if len(data) != n:
            raise DumpFormatError(f"short read at {offset:#x}")
        return data

    return rd


def open_dump(read: ReadFn, size: int) -> Dump:
    try:
        return _open(_checked(read, size), size)
    except struct.error as exc:
        raise DumpFormatError(f"malformed dump header: {exc}") from exc


def _open(read: ReadFn, size: int) -> Dump:
    if size <= 0:
        raise DumpFormatError("the dump is empty")
    kind = detect(read(0, min(HEAD, size)))
    if kind in UNSUPPORTED:
        raise UnsupportedDump(kind)
    meta: dict[str, Any] = {}
    warnings: list[str] = []
    if kind == "lime":
        runs, meta = lime_runs(read, size)
        if meta["trailing_bytes"]:
            warnings.append(f"{meta['trailing_bytes']} bytes after the last LiME range ignored")
    elif kind == "elfcore":
        runs, meta = elf_runs(read, size)
    elif kind in ("crashdump64", "crashdump32"):
        runs, meta = crashdump_runs(read, size, 64 if kind == "crashdump64" else 32)
        if meta["dump_type"] == "kernel":
            warnings.append("kernel memory dump: user-mode pages are not in the file")
    elif kind == "minidump":
        runs, meta = minidump_runs(read, size)
        if not runs:
            warnings.append("the minidump holds no process memory (module and thread lists only)")
        if meta["lsass"]:
            warnings.append("LSASS process dump: holds credential material (T1003.001)")
    else:
        runs = [Run(0, 0, size)]
        if size % PAGE:
            warnings.append(f"raw dump size {size} is not a multiple of {PAGE}: maybe truncated or not a memory image")
    if not runs and kind != "minidump":
        raise DumpFormatError(f"{kind}: no memory ranges in the dump")
    return Dump(kind, size, PhysicalLayer(read, runs, size), meta, warnings)
