# FILE: tests/test_apfs_meta.py
"""APFS clones, sparse files and firmlinks (T-010d3): own parser on a built container + the fixture."""
from typing import Any

import pytest

from analizator.contracts.types import FileEntry
from analizator.fs.apfs_meta import (
    INODE_IS_SPARSE,
    INODE_WAS_CLONED,
    INODE_WAS_EVER_CLONED,
    parse_firmlinks,
    scan_tree,
)
from analizator.fs.apfs_snap import ApfsContainer
from analizator.fs.apfs_snapfs import ApfsSnapshotFileSystem
from analizator.fs.apfs_tree import FsTree
from analizator.plugins.standard.macos_apfsmeta import scan_apfsmeta
from tests.apfs_build import BS, S_IFDIR, S_IFREG, Src, Tree, build
from tests.apfs_fixture import SNAP, Blocks

FIRMLINKS = b"/AppleInternal\tAppleInternal\n/Applications\tApplications\n/Users\tUsers\n\n#bad line\n"


def _tree() -> bytes:
    t = Tree()
    t.inode(2, 1, "root", S_IFDIR | 0o755)
    t.drec(2, "orig.bin", 16, 8)
    t.drec(2, "copy.bin", 17, 8)
    t.drec(2, "sparse.img", 18, 8)
    t.drec(2, "Users", 19, 4)
    t.drec(2, "plain.txt", 20, 8)
    t.drec(2, "firmlinks", 21, 8)
    shared = [t.block(b"A" * BS), t.block(b"B" * BS)]
    t.inode(16, 2, "orig.bin", S_IFREG | 0o644, size=2 * BS, iflags=INODE_WAS_EVER_CLONED)
    t.inode(17, 2, "copy.bin", S_IFREG | 0o644, private=1017, size=2 * BS,
            iflags=INODE_WAS_CLONED | INODE_WAS_EVER_CLONED)
    for i, b in enumerate(shared):
        t.extent(16, i * BS, BS, b)
        t.extent(1017, i * BS, BS, b)
    t.inode(18, 2, "sparse.img", S_IFREG | 0o644, size=10 * BS, iflags=INODE_IS_SPARSE, sparse=8 * BS)
    t.extent(18, 0, BS, t.block(b"head"))
    t.extent(18, BS, 4 * BS, 0)  # explicit hole
    t.extent(18, 7 * BS, BS, t.block(b"tail"))  # gap 5..7, then 8..10 past the last extent
    t.inode(19, 2, "Users", S_IFDIR | 0o755)
    t.xattr(19, "com.apple.fs.firmlink", b"Users\0")
    t.inode(20, 2, "plain.txt", S_IFREG | 0o644, size=3)
    t.extent(20, 0, BS, t.block(b"abc"))
    t.inode(21, 2, "firmlinks", S_IFREG | 0o644, size=len(FIRMLINKS))
    t.extent(21, 0, BS, t.block(FIRMLINKS))
    return build(t)


@pytest.fixture(scope="module")
def tree() -> FsTree:
    s = Src(_tree())
    c = ApfsContainer(s, 0, s.size)  # type: ignore[arg-type]
    v = c.volume(0)
    return FsTree(c.blk, v.omap_paddr, v.root_tree_oid, None, v.hashed_names)


def test_scan_tree_finds_clones_sparse_firmlink(tree: FsTree) -> None:
    scan = scan_tree(tree)
    assert sorted(scan.items) == [16, 17, 18, 19] and not scan.errors and not scan.truncated
    assert scan.items[16].clone_partners == [17] and scan.items[17].clone_partners == [16]
    assert scan.items[17].cloned and scan.items[17].private_id == 1017
    sp = scan.items[18]
    assert sp.sparse and sp.sparse_bytes == 8 * BS and (sp.holes, sp.hole_bytes) == (3, 8 * BS)
    assert scan.items[19].firmlink == "Users" and not scan.items[19].cloned


class FakeFs:
    """Paths of the built tree; meta_tree() like ApfsFileSystem/ApfsSnapshotFileSystem."""
    fs_type = "apfs"

    def __init__(self, tree: FsTree) -> None:
        self.tree = tree
        names = {16: "orig.bin", 17: "copy.bin", 18: "sparse.img", 19: "Users", 20: "plain.txt"}
        self.entries = [FileEntry("/" + n, i, "dir" if i == 19 else "file", 0) for i, n in names.items()]
        self.entries.append(FileEntry("/usr/share/firmlinks", 21, "file", len(FIRMLINKS)))

    def meta_tree(self) -> FsTree:
        return self.tree

    def read(self, path: str, offset: int, size: int) -> bytes:
        return FIRMLINKS[offset:offset + size]


def test_detector_artifacts(tree: FsTree) -> None:
    errors: list[str] = []
    fs = FakeFs(tree)
    arts = list(scan_apfsmeta(fs, fs.entries, errors))  # type: ignore[arg-type]
    by: dict[str, list[Any]] = {}
    for a in arts:
        by.setdefault(a.kind, []).append(a)
    assert not errors
    clones = {a.source_path: a.data for a in by["apfs_clone"]}
    assert clones["/copy.bin"]["is_clone"] and clones["/copy.bin"]["shares_blocks_with"] == ["/orig.bin"]
    assert not clones["/orig.bin"]["is_clone"] and clones["/orig.bin"]["shares_blocks_with"] == ["/copy.bin"]
    assert [a.data["hole_bytes"] for a in by["apfs_sparse"]] == [8 * BS]
    fl = {(a.data.get("path"), a.data["target"]) for a in by["apfs_firmlink"]}
    assert fl == {(None, "Users"), ("/AppleInternal", "AppleInternal"), ("/Applications", "Applications"),
                  ("/Users", "Users")}


def test_detector_skips_other_fs_and_reports_errors() -> None:
    class Other:
        fs_type = "ntfs"

    class Broken:
        fs_type = "apfs"

        def meta_tree(self) -> None:
            raise RuntimeError("volume 0 is encrypted")

    errors: list[str] = []
    assert list(scan_apfsmeta(Other(), [], errors)) == []  # type: ignore[arg-type]
    assert list(scan_apfsmeta(Broken(), [], errors)) == []  # type: ignore[arg-type]
    assert errors == ["apfsmeta: volume 0 is encrypted"]


def test_parse_firmlinks() -> None:
    assert parse_firmlinks(b"/a\tb\r\n\n/x\n\t\n") == [("/a", "b")]


def test_synthetic_image_live_and_snapshot_have_no_false_positives() -> None:
    pyfsapfs = pytest.importorskip("pyfsapfs")
    from analizator.fs.apfs import ApfsFileSystem

    src = Blocks()
    for fs in (ApfsFileSystem(src, 0, src.size, 0, lib=pyfsapfs),  # type: ignore[arg-type]
               ApfsSnapshotFileSystem(src, 0, src.size, 0, SNAP)):  # type: ignore[arg-type]
        errors: list[str] = []
        arts = list(scan_apfsmeta(fs, fs.walk(), errors))  # type: ignore[arg-type]
        assert not errors and not [a for a in arts if a.kind != "apfs_firmlink"]


def test_firmlinks_past_the_former_one_mib_cap():
    path = "/usr/share/firmlinks"
    prefix = b"# comment\r\n" * ((1 << 20) // 11 + 1)
    data = b"/Library\tLibrary\n" + prefix + "/Żółć\tŻółć".encode()

    class Fs:
        fs_type = "apfs"

        def read(self, p, offset, size):
            assert p == path and size <= 1 << 20
            return data[offset:offset + min(size, 7 * 1024 + 1)]

    errors = []
    results = list(scan_apfsmeta(Fs(), [FileEntry(path, 1, "file", len(data))], errors))
    assert [(a.data["path"], a.data["target"]) for a in results] == [
        ("/Library", "Library"), ("/Żółć", "Żółć"),
    ]
    assert errors == []


def test_firmlinks_warns_on_oversized_lines_and_short_reads(monkeypatch):
    from analizator.plugins.standard import macos_apfsmeta

    monkeypatch.setattr(macos_apfsmeta, "_MAX_LINE_BYTES", 32)
    path = macos_apfsmeta.FIRMLINKS_FILE
    data = b"x" * 100 + b"\n/a\ta\n/b\t"

    class Fs:
        fs_type = "apfs"

        def read(self, _path, offset, size):
            return data[offset:offset + min(size, 8)]

    errors = []
    results = list(scan_apfsmeta(Fs(), [FileEntry(path, 1, "file", len(data) + 10)], errors))
    assert [a.data["path"] for a in results] == ["/a"]
    assert [msg for msg in errors if "short read" in msg and path in msg]
    assert [msg for msg in errors if "omitted 1 firmlink line" in msg and path in msg]
