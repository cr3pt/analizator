# FILE: src/analizator/plugins/standard/windows_recyclebin.py
"""Windows Recycle Bin (T-052e): $Recycle.Bin/<SID>/$I...... metadata files; detector `recyclebin`.

$I v1 (Vista-8.1): version, size, deletion FILETIME, original path (fixed 260 UTF-16 chars).
$I v2 (Windows 10+): version, size, deletion FILETIME, path length (chars), path.
The matching $R file holds the content; present=False means it was purged or never copied.
Source: libyal/dtformats "Windows Recycle.Bin file formats".
"""
import re
import struct
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.artifacts.ntfs_record import NtfsError, ft
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "windows.recyclebin"
MAX_I = 64 * 1024
MAX_ITEMS = 100_000
_I = re.compile(r"^/\$Recycle\.Bin/(?P<sid>[^/]+)/\$I(?P<id>[^/:]+)$", re.IGNORECASE)


def parse_i(b: bytes) -> dict[str, Any]:
    if len(b) < 24:
        raise NtfsError("short $I file")
    version, size, when = struct.unpack_from("<QqQ", b, 0)
    if version == 1:
        raw = b[24:24 + 520]
    elif version == 2:
        if len(b) < 28:
            raise NtfsError("short $I v2 file")
        n = struct.unpack_from("<I", b, 24)[0]
        if n > 32768 or 28 + 2 * n > len(b):
            raise NtfsError("$I path length past the file")
        raw = b[28:28 + 2 * n]
    else:
        raise NtfsError(f"unknown $I version {version}")
    path = raw.decode("utf-16-le", "replace").split("\0", 1)[0]
    return {"version": version, "size": size, "deleted_ns": ft(when), "original_path": path}


def scan_recyclebin(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    seen: dict[str, FileEntry] = {}
    items: list[tuple[FileEntry, str, str]] = []
    for e in entries:
        if not e.path.lower().startswith("/$recycle.bin/"):
            continue
        seen[e.path.lower()] = e
        m = _I.match(e.path)
        if m and e.kind == "file" and len(items) < MAX_ITEMS:
            items.append((e, m["sid"], m["id"]))
    for e, sid, ident in items:
        try:
            info = parse_i(fs.read(e.path, 0, min(e.size, MAX_I)))
        except (OSError, NtfsError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        r_path = e.path.rsplit("/", 1)[0] + "/$R" + ident
        r = seen.get(r_path.lower())
        data = {"severity": "info", "sid": sid, **info, "r_path": r_path, "r_present": r is not None,
                "r_allocated": r.allocated if r else None, "i_allocated": e.allocated}
        yield Artifact(MODULE, "recyclebin_item", e.path, info["deleted_ns"], data)
