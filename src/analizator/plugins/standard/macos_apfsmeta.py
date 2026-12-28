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
from analizator.fs.apfs_meta import INODE_WAS_CLONED, MetaScan, parse_firmlinks, scan_tree

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.apfs"
FIRMLINKS_FILE = "/usr/share/firmlinks"
MAX_FIRMLINKS_FILE = 1 << 20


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
    try:
        data = fs.read(e.path, 0, min(e.size, MAX_FIRMLINKS_FILE))
    except (OSError, ValueError) as exc:
        errors.append(f"apfsmeta: cannot read {e.path}: {exc}")
        return
    for src, dst in parse_firmlinks(data):
        yield Artifact(MODULE, "apfs_firmlink", e.path, e.mtime_ns,
                       {"path": src, "target": dst, "source": FIRMLINKS_FILE})
