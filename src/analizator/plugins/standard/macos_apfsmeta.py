# FILE: src/analizator/plugins/standard/macos_apfsmeta.py
"""Detector `apfsmeta` (T-010d3): APFS clones, sparse files and firmlinks as artifacts.

Clones matter because a copy made with `cp -c`/Finder shares blocks with its source (the copy's
times are its own, the data's history is not); sparse files can hide in a small allocation;
firmlinks join the read-only System volume to the Data volume (/usr/share/firmlinks and the
com.apple.fs.firmlink xattr), so a path seen on one volume may live on the other.
"""
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.contracts.types import Artifact, FileEntry
from analizator.detect.hashlist import file_chunks
from analizator.fs.apfs_meta import INODE_WAS_CLONED, MetaScan, parse_firmlinks, scan_tree
from analizator.ipc.messages import MAX_ARTIFACT_JSON

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.apfs"
FIRMLINKS_FILE = "/usr/share/firmlinks"
# Bound one malformed record so a file without line breaks cannot exhaust the
# worker or exceed the IPC artifact limit. This is not a limit on the file.
_MAX_LINE_BYTES = MAX_ARTIFACT_JSON // 16


def _meta(fs: Any, errors: list[str]) -> MetaScan | None:
    getter = getattr(fs, "meta_tree", None)
    if getter is None:
        return None
    try:
        scan = scan_tree(getter())
    except Exception as exc:  # hostile or encrypted volume: report, keep the rest of the scan
        errors.append(f"apfsmeta: {exc}")
        return None
    errors.extend(f"apfsmeta: {e}" for e in scan.errors[:100])
    if scan.truncated:
        errors.append("apfsmeta: too many clones/sparse files; list truncated")
    return scan


def _file_artifacts(e: FileEntry, it: Any, paths: dict[int, str]) -> Iterator[Artifact]:
    if it.cloned:
        yield Artifact(MODULE, "apfs_clone", e.path, e.mtime_ns, {
            "inode": e.inode, "size": e.size, "is_clone": bool(it.iflags & INODE_WAS_CLONED),
            "ever_cloned": True, "shares_blocks_with": [paths.get(o, f"inode {o}") for o in it.clone_partners],
            "btime_ns": e.btime_ns})
    if it.sparse:
        yield Artifact(MODULE, "apfs_sparse", e.path, e.mtime_ns, {
            "inode": e.inode, "size": e.size, "sparse_bytes": it.sparse_bytes, "holes": it.holes,
            "hole_bytes": it.hole_bytes})
    if it.firmlink is not None:
        yield Artifact(MODULE, "apfs_firmlink", e.path, e.mtime_ns, {
            "inode": e.inode, "target": it.firmlink, "source": "xattr com.apple.fs.firmlink"})


def scan_apfsmeta(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    if getattr(fs, "fs_type", "") != "apfs":
        return
    scan = _meta(fs, errors)
    hits: list[tuple[FileEntry, Any]] = []
    paths: dict[int, str] = {}
    for e in entries:
        if scan is not None and e.inode in scan.items:
            hits.append((e, scan.items[e.inode]))
            paths.setdefault(e.inode, e.path)
        if e.path == FIRMLINKS_FILE and e.kind == "file":
            yield from _firmlinks_file(fs, e, errors)
    for e, it in hits:
        yield from _file_artifacts(e, it, paths)


def _firmlinks_file(fs: FileSystem, e: FileEntry, errors: list[str]) -> Iterator[Artifact]:
    def record(line: bytes) -> Iterator[Artifact]:
        for src, dst in parse_firmlinks(line):
            yield Artifact(MODULE, "apfs_firmlink", e.path, e.mtime_ns,
                           {"path": src, "target": dst, "source": FIRMLINKS_FILE})

    tail = b""
    dropping = False
    oversized = 0
    try:
        for chunk in file_chunks(fs, e):
            parts = chunk.split(b"\n")
            for part in parts[:-1]:
                if not dropping:
                    if len(tail) + len(part) <= _MAX_LINE_BYTES:
                        yield from record(tail + part)
                    else:
                        oversized += 1
                tail = b""
                dropping = False
            if not dropping:
                if len(tail) + len(parts[-1]) <= _MAX_LINE_BYTES:
                    tail += parts[-1]
                else:
                    oversized += 1
                    dropping = True
                    tail = b""
        if tail:
            yield from record(tail)
    except (OSError, ValueError) as exc:
        errors.append(f"apfsmeta: cannot read all of {e.path}: {exc}")
    if oversized:
        errors.append(f"apfsmeta: {e.path}: omitted {oversized} firmlink line(s) longer than {_MAX_LINE_BYTES} bytes")
