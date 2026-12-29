# FILE: src/analizator/plugins/standard/binary_ids.py
"""Detector `binids` (T-059f): identifiers of executables on a filesystem, read with the same parsers
and the same one-page view as in memory (memory.carve_headers), so a mapped image found in RAM can be
matched with its file: ELF GNU build-id, Mach-O LC_UUID (every slice of a fat binary), PE
TimeDateStamp+SizeOfImage. Run on demand by `memory correlate`, not by the default scan."""
import struct
from collections.abc import Iterable, Iterator

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.macho import MachOError, fat_slices, kind
from analizator.memory.carve_headers import PAGE, PARSERS
from analizator.scan_activity import Activity, span

MODULE = "detect.binids"
FAT = (b"\xca\xfe\xba\xbe", b"\xca\xfe\xba\xbf")
MAGICS = tuple(m for m, _ in PARSERS if m != b"regf")


def _ids(found: dict[str, object]) -> dict[str, object] | None:
    keep: dict[str, object] = {k: found[k] for k in ("type", "build_id", "uuid", "key", "dylib_name") if k in found}
    return keep if len(keep) > 1 else None


def _parse(page: bytes) -> dict[str, object] | None:
    page = page.ljust(PAGE, b"\0")
    for magic, parse in PARSERS:
        if magic in MAGICS and page.startswith(magic):
            try:
                found = parse(page)
            except (struct.error, IndexError, ValueError):
                return None
            return _ids(found) if found else None
    return None


def _fat_slices(fs: FileSystem, e: FileEntry, head: bytes) -> Iterator[int]:
    if kind(head) != "fat":
        return
    try:
        for off, _ in fat_slices(lambda pos, length: fs.read(e.path, pos, length), e.size):
            yield off
    except MachOError as exc:
        raise OSError(str(exc)) from exc


def file_ids(fs: FileSystem, e: FileEntry) -> Iterator[dict[str, object]]:
    head = fs.read(e.path, 0, PAGE)
    if head[:4] in FAT:
        for off in _fat_slices(fs, e, head):
            ids = _parse(fs.read(e.path, off, PAGE))
            if ids:
                yield {**ids, "slice_offset": off}
    elif head.startswith(MAGICS):
        ids = _parse(head)
        if ids:
            yield ids


def scan_binids(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
                activity: Activity | None = None) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or e.size < 64:
            continue
        try:
            with span(activity, "binids", e.path):
                for ids in file_ids(fs, e):
                    yield Artifact(MODULE, "binary_id", e.path, None, {"severity": "info", **ids})
        except OSError as exc:
            errors.append(f"{e.path}: {exc}")
