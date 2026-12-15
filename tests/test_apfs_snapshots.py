# FILE: tests/test_apfs_snapshots.py
"""APFS snapshots through the own parser (T-010d) on a fixture cut from the synthetic macOS image."""
import gzip
import hashlib
import json
import struct
import zlib
from pathlib import Path

import pytest

from analizator.cli import main
from analizator.fs import apfs_decmpfs as dm
from analizator.fs.apfs_obj import ApfsFormatError, checksum_ok, fletcher64
from analizator.fs.apfs_snap import ApfsContainer
from analizator.fs.apfs_snapfs import ApfsSnapshotFileSystem
from analizator.worker.tasks.fs import TaskParamsError, validate

FIX = Path(__file__).parent / "data" / "apfs" / "synthetic_snap.fix.gz"
SNAP = "com.apple.TimeMachine.2026-11-22-120000.local"
DELETED = ["/Users/jdoe/Documents/eksport.zip", "/Users/jdoe/Documents/umowa_poufna.pdf",
           "/Users/jdoe/Pictures/IMG_0001.jpg", "/Users/jdoe/Pictures/IMG_0002.jpg",
           "/Users/jdoe/Pictures/diagram.png"]
SNAP_NS = 1795348800_006999999  # 2026-11-22 12:00:00 UTC (+ VM clock drift)


class Blocks:
    """ImageSource over the fixture: kept blocks, zeros elsewhere."""

    def __init__(self) -> None:
        raw = gzip.decompress(FIX.read_bytes())
        assert raw[:8] == b"APFSFIX1"
        self.bs, self.count, n = struct.unpack_from("<IQI", raw, 8)
        self.blocks: dict[int, bytes] = {}
        pos = 24
        for _ in range(n):
            i, = struct.unpack_from("<I", raw, pos)
            self.blocks[i] = raw[pos + 4:pos + 4 + self.bs]
            pos += 4 + self.bs
        self.size = self.bs * self.count

    def read_at(self, off: int, n: int) -> bytes:
        out = bytearray()
        while n > 0 and off < self.size:
            i, skip = divmod(off, self.bs)
            take = min(n, self.bs - skip, self.size - off)
            out += self.blocks.get(i, bytes(self.bs))[skip:skip + take]
            off, n = off + take, n - take
        return bytes(out)


@pytest.fixture(scope="module")
def src() -> Blocks:
    return Blocks()


@pytest.fixture(scope="module")
def snapfs(src: Blocks) -> ApfsSnapshotFileSystem:
    return ApfsSnapshotFileSystem(src, 0, src.size, 0, SNAP)


def test_checksum(src: Blocks) -> None:
    b = src.blocks[0]
    assert checksum_ok(b) and struct.unpack_from("<Q", b)[0] == fletcher64(b)
    assert not checksum_ok(b[:100] + b"\1" + b[101:])


def test_container_and_snapshot_list(src: Blocks) -> None:
    c = ApfsContainer(src, 0, src.size)
    assert c.info.block_size == 4096
    vols = c.volumes()
    assert [v.name for v in vols] == ["Macintosh HD"] and vols[0].num_snapshots == 1
    snaps = c.snapshots(vols[0])
    assert [(s.name, s.xid) for s in snaps] == [(SNAP, 143)]
    assert snaps[0].create_ns == SNAP_NS
    assert c.find_snapshot(vols[0], "143") == snaps[0]
    with pytest.raises(ApfsFormatError, match="available: com.apple.TimeMachine"):
        c.find_snapshot(vols[0], "nope")
    with pytest.raises(ApfsFormatError, match="no APFS volume 3"):
        c.volume(3)


def test_snapshot_holds_files_deleted_later(snapfs: ApfsSnapshotFileSystem) -> None:
    paths = {e.path: e for e in snapfs.walk()}
    assert len(paths) == 290 and not snapfs.errors
    assert all(p in paths for p in DELETED)
    assert "/Users/jdoe/.zsh_history" not in paths  # written after the snapshot
    pdf = snapfs.read("/Users/jdoe/Documents/umowa_poufna.pdf", 0, 1 << 20)
    assert hashlib.sha256(pdf).hexdigest().startswith("7358013425541ba2")
    png = snapfs.read("/Users/jdoe/Pictures/diagram.png", 0, 1 << 20)
    assert hashlib.sha256(png).hexdigest().startswith("d129135f741d8016")
    assert snapfs.read("/Users/jdoe/Pictures/diagram.png", 1, 3) == b"PNG"
    e = snapfs.stat("/users/JDOE/Pictures/IMG_0001.jpg")  # case-insensitive volume
    assert e.kind == "file" and e.size == 2161 and e.inode == 277


def test_live_volume_lacks_deleted_files(src: Blocks) -> None:
    pyfsapfs = pytest.importorskip("pyfsapfs")
    from analizator.fs.apfs import ApfsFileSystem

    live = {e.path for e in ApfsFileSystem(src, 0, src.size, 0, lib=pyfsapfs).walk()}
    assert not set(DELETED) & live and "/Users/jdoe/.zsh_history" in live


def test_xattrs_symlink_added_time(snapfs: ApfsSnapshotFileSystem) -> None:
    x = snapfs.xattrs("/Users/jdoe/Downloads/raport_Q3.zip")
    assert x["com.apple.quarantine"].startswith(b"0083;")
    assert b"files.example.net" in x["com.apple.metadata:kMDItemWhereFroms"]
    assert snapfs.stat("/etc").kind == "symlink" and snapfs.read("/etc", 0, 100) == b"private/etc"
    assert snapfs.added_time_ns("/Users/jdoe/Pictures/IMG_0001.jpg") == 1795262400008999999
    with pytest.raises(FileNotFoundError):
        snapfs.stat("/Users/jdoe/nothing")


def test_corrupt_superblock_rejected(src: Blocks) -> None:
    class Bad(Blocks):
        def __init__(self) -> None:
            self.__dict__.update(src.__dict__)
            self.blocks = {i: (b if i != 0 else b[:200] + b"\xff" + b[201:]) for i, b in src.blocks.items()}
            self.blocks = {i: b for i, b in self.blocks.items() if not (b[32:36] == b"NXSB" and i != 0)}

    with pytest.raises(ApfsFormatError, match="no valid container superblock"):
        ApfsContainer(Bad(), 0, src.size)


def _attr(ctype: int, size: int, payload: bytes = b"") -> bytes:
    return struct.pack("<IIQ", dm.MAGIC, ctype, size) + payload


def test_decmpfs_inline_types() -> None:
    data = b"hello decmpfs " * 50
    assert dm.read_compressed(_attr(3, len(data), zlib.compress(data)), None, 0, 1 << 20) == data  # type: ignore[arg-type]
    assert dm.read_compressed(_attr(3, 5, b"\xffhello"), None, 1, 3) == b"ell"  # type: ignore[arg-type]
    assert dm.read_compressed(_attr(7, 5, b"\x06hello"), None, 0, 10) == b"hello"  # type: ignore[arg-type]
    assert dm.decmpfs_size(_attr(1, 7)) == 7
    with pytest.raises(dm.DecmpfsError):
        dm.read_compressed(b"xxxx" + _attr(3, 5)[4:], None, 0, 5)  # type: ignore[arg-type]
    with pytest.raises(dm.DecmpfsError, match="unsupported"):
        dm.read_compressed(_attr(99, 5), None, 0, 5)  # type: ignore[arg-type]


def test_decmpfs_resource_fork_chunks() -> None:
    data = bytes(range(256)) * 600  # 153600 bytes = 3 chunks
    chunks = [zlib.compress(data[i:i + dm.CHUNK]) for i in range(0, len(data), dm.CHUNK)]
    table = struct.pack("<I", len(chunks))
    off = 4 + 8 * len(chunks)
    for c in chunks:
        table += struct.pack("<II", off, len(c))
        off += len(c)
    body = table + b"".join(chunks)
    fork = struct.pack(">IIII", 0x100, 0x100 + 4 + len(body), len(body), 0).ljust(0x100, b"\0") \
        + struct.pack(">I", len(body)) + body

    def rsrc(o: int, n: int) -> bytes:
        return fork[o:o + n]

    assert dm.read_compressed(_attr(4, len(data)), rsrc, 0, 1 << 20) == data
    assert dm.read_compressed(_attr(4, len(data)), rsrc, 70000, 100) == data[70000:70100]
    raw = [data[i:i + dm.CHUNK] for i in range(0, len(data), dm.CHUNK)]
    offs = [4 * (len(raw) + 1)]
    for r in raw:
        offs.append(offs[-1] + len(r))
    fork10 = struct.pack(f"<{len(offs)}I", *offs) + b"".join(raw)
    assert dm.read_compressed(_attr(10, len(data)), lambda o, n: fork10[o:o + n], 65530, 20) == data[65530:65550]


def test_decmpfs_lzfse() -> None:
    liblzfse = pytest.importorskip("liblzfse")
    data = b"lzfse " * 1000
    comp = bytes(liblzfse.compress(data))
    assert dm.read_compressed(_attr(11, len(data), comp), None, 6, 6) == b"lzfse "  # type: ignore[arg-type]


def test_worker_params_snapshot() -> None:
    assert validate({"op": "snapshots", "size": 4096})["snapshot"] is None
    assert validate({"op": "walk", "size": 1, "snapshot": SNAP})["snapshot"] == SNAP
    for bad in ("", "x" * 256, 5):
        with pytest.raises(TaskParamsError):
            validate({"op": "walk", "size": 1, "snapshot": bad})


@pytest.fixture(scope="module")
def raw_image(src: Blocks, tmp_path_factory: pytest.TempPathFactory) -> str:
    p = tmp_path_factory.mktemp("apfs") / "container.raw"
    with open(p, "wb") as f:  # sparse file: only the kept blocks are written
        f.truncate(src.size)
        for i, b in src.blocks.items():
            f.seek(i * src.bs)
            f.write(b)
    return str(p)


def test_cli_snapshots_and_ls_through_worker(raw_image: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["snapshots", raw_image, "--json"]) == 0
    vols = json.loads(capsys.readouterr().out)["volumes"]
    assert vols[0]["name"] == "Macintosh HD" and vols[0]["snapshots"][0]["name"] == SNAP
    assert vols[0]["snapshots"][0]["create"].startswith("2026-11-22T12:00:00")
    assert main(["ls", raw_image, "--snapshot", "143", "--path", "/Users/jdoe/Pictures", "--json"]) == 0
    names = [json.loads(line)["path"] for line in capsys.readouterr().out.splitlines()]
    assert "/Users/jdoe/Pictures/IMG_0002.jpg" in names
    assert main(["ls", raw_image, "--path", "/Users/jdoe/Pictures", "--json"]) == 0
    assert "IMG_0002" not in capsys.readouterr().out


def test_cli_unknown_snapshot_fails(raw_image: str, capsys: pytest.CaptureFixture[str]) -> None:
    assert main(["ls", raw_image, "--snapshot", "missing"]) != 0
    assert "no snapshot 'missing'" in capsys.readouterr().err
