# FILE: tests/test_apfs_encrypted.py
"""Encrypted APFS volumes through the own parser (T-010d5): unlock, live tree, snapshots."""
import gzip
import json
from pathlib import Path

import pytest

from analizator.cli import main
from analizator.fs.apfs_obj import ApfsFormatError
from analizator.fs.apfs_snap import ApfsContainer
from analizator.fs.apfs_snapfs import ApfsSnapshotFileSystem
from tests.apfs_build import BS, S_IFDIR, S_IFREG, Src, Tree, _xts, build

pytest.importorskip("cryptography")
from analizator.fs.apfs_crypto import der, parse_wrapped, xts_decrypt

DATA = Path(__file__).parent / "data"
PW = "pass-1"


def _trees() -> tuple[Tree, Tree]:
    old, new = Tree(), Tree()
    for t in (old, new):
        t.inode(2, 1, "root", S_IFDIR | 0o755)
    b1, b2 = new.block(b"secret old contract"), new.block(b"new notes")
    old.drec(2, "contract.txt", 16, 8)
    old.inode(16, 2, "contract.txt", S_IFREG | 0o644, size=19)
    old.extent(16, 0, BS, b1)
    new.drec(2, "notes.txt", 17, 8)
    new.inode(17, 2, "notes.txt", S_IFREG | 0o644, size=9)
    new.extent(17, 0, BS, b2)
    return new, old


@pytest.fixture(scope="module")
def enc() -> Src:
    new, old = _trees()
    return Src(build(new, snapshot=old, password=PW))


def _files(fs: ApfsSnapshotFileSystem) -> dict[str, bytes]:
    return {e.path: fs.read(e.path, 0, 100) for e in fs.walk()}


def test_encrypted_snapshot_and_live(enc: Src) -> None:
    assert b"secret old contract" not in enc.raw and b"new notes" not in enc.raw
    c = ApfsContainer(enc, 0, enc.size)  # type: ignore[arg-type]
    vol = c.volume(0)
    assert not vol.fs_flags & 1 and [s.name for s in c.snapshots(vol)] == ["snap-1"]
    snap = ApfsSnapshotFileSystem(enc, 0, enc.size, 0, "snap-1", PW)  # type: ignore[arg-type]
    assert _files(snap) == {"/contract.txt": b"secret old contract"}
    live = ApfsSnapshotFileSystem(enc, 0, enc.size, 0, None, PW)  # type: ignore[arg-type]
    assert _files(live) == {"/notes.txt": b"new notes"}


def test_wrong_or_missing_password(enc: Src) -> None:
    with pytest.raises(ApfsFormatError, match="wrong password"):
        ApfsSnapshotFileSystem(enc, 0, enc.size, 0, "snap-1", "nope")  # type: ignore[arg-type]
    with pytest.raises(ApfsFormatError, match="encrypted and locked"):
        ApfsSnapshotFileSystem(enc, 0, enc.size, 0, "snap-1")  # type: ignore[arg-type]


def test_xts_by_hand_matches_cryptography() -> None:
    data = bytes(range(256)) * 4
    k1, k2 = b"a" * 16, b"b" * 16
    assert xts_decrypt(k1, k2, _xts(k1, k2, data, 77), 77) == data  # hand-made encrypt, library decrypt
    assert xts_decrypt(k1, k1, _xts(k1, k1, data, 5), 5) == data  # hand-made both ways (equal keys)


def test_packed_values_bounds() -> None:
    assert list(der(b"\x81\x02ab\x00\x00junk")) == [(0x81, b"ab")]
    assert list(der(b"\x83\x81\x03xyz")) == [(0x83, b"xyz")]
    with pytest.raises(ApfsFormatError):
        list(der(b"\x83\x10ab"))
    with pytest.raises(ApfsFormatError, match="no wrapped key"):
        parse_wrapped(b"\x30\x00")


def test_dfvfs_encrypted_volume_matches_libfsapfs(tmp_path: Path) -> None:
    """dfvfs apfs_encrypted.dmg (macOS, password apfs-TEST): own decryption == libfsapfs."""
    pyfsapfs = pytest.importorskip("pyfsapfs")
    from analizator.fs.apfs import ApfsFileSystem

    raw = gzip.decompress((DATA / "apfs_encrypted.dmg.gz").read_bytes())
    off = raw.find(b"NXSB") - 32
    src = Src(raw[off:])
    own = ApfsSnapshotFileSystem(src, 0, src.size, 0, None, "apfs-TEST")  # type: ignore[arg-type]
    lib = ApfsFileSystem(src, 0, src.size, 0, password="apfs-TEST", lib=pyfsapfs)  # type: ignore[arg-type]
    a, b = {e.path: e for e in own.walk()}, {e.path: e for e in lib.walk()}
    assert a.keys() == b.keys() and "/passwords.txt" in a and not own.errors
    for p, e in b.items():
        assert (a[p].kind, a[p].inode, a[p].mtime_ns, a[p].btime_ns) == (e.kind, e.inode, e.mtime_ns, e.btime_ns)
        if e.kind == "file":
            assert own.read(p, 0, 1 << 20) == lib.read(p, 0, 1 << 20)
    assert own.read("/passwords.txt", 0, 19) == b"place,user,password"
    meta = lib.meta_tree()  # own parser behind libfsapfs, unlocked with the same password
    assert meta.records(2).drecs


def test_cli_ls_encrypted_snapshot_through_worker(enc: Src, tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                  capsys: pytest.CaptureFixture[str]) -> None:
    img = tmp_path / "enc.raw"
    img.write_bytes(enc.raw)
    assert main(["snapshots", str(img), "--json"]) == 0
    vols = json.loads(capsys.readouterr().out)["volumes"]
    assert vols[0]["encrypted"] and vols[0]["snapshots"][0]["name"] == "snap-1"
    monkeypatch.setenv("EVPW", PW)
    assert main(["ls", str(img), "--snapshot", "snap-1", "--password-env", "EVPW", "--json"]) == 1  # no legal basis
    assert "legal-basis" in capsys.readouterr().err
    assert main(["ls", str(img), "--snapshot", "snap-1", "--password-env", "EVPW", "--legal-basis", "test",
                 "--json"]) == 0
    assert [json.loads(line)["path"] for line in capsys.readouterr().out.splitlines()] == ["/contract.txt"]
    monkeypatch.setenv("EVPW", "wrong")
    assert main(["ls", str(img), "--snapshot", "snap-1", "--password-env", "EVPW", "--legal-basis", "test"]) != 0
    assert "wrong password" in capsys.readouterr().err
