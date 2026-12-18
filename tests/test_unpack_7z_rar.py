# FILE: tests/test_unpack_7z_rar.py
"""T-048b: 7z (py7zr, AES password; libarchive fallback) and RAR v4/v5 (host libarchive) unpacking.

tests/data/unpack/rar4.rar, rar5.rar, rar4_encrypted.rar: libarchive test suite (BSD-2-Clause),
test_read_format_rar.rar, test_read_format_rar5_compressed.rar, test_read_format_rar_encryption_data.rar.
"""
import hashlib
import io
import json
import os
from pathlib import Path

import pytest

from analizator.private_output import unpack_folder
from analizator.unpack import UnpackError, unpack_archive

DATA = Path(__file__).parent / "data" / "unpack"
DISK = b"\x00" * 510 + b"\x55\xaa" + os.urandom(90_000) + bytes(700_000)  # > one 512 KiB chunk


def _libarchive():
    from analizator.unpack import libarchive

    try:
        return libarchive.load()
    except libarchive.LibarchiveUnavailable:
        pytest.skip("no libarchive on this host")


def _7z(path: Path, members: dict[str, bytes], password: str | None = None, header: bool = False) -> None:
    py7zr = pytest.importorskip("py7zr")
    with py7zr.SevenZipFile(path, "w", password=password, header_encryption=header) as z:
        for name, data in members.items():
            z.writestr(data, name)


def test_7z_members_and_manifest(tmp_path):
    arch = tmp_path / "e.7z"
    _7z(arch, {"img/disk.dd": DISK, "notes.txt": b"chain of custody\n"})
    r = unpack_archive(str(arch))
    assert r.format == "7z" and r.errors == []
    assert (unpack_folder(str(arch)) / "img" / "disk.dd").read_bytes() == DISK
    man = json.loads(Path(r.manifest).read_text())
    got = {f["path"]: f["sha256"] for f in man["files"]}
    assert got["img/disk.dd"] == hashlib.sha256(DISK).hexdigest() and "notes.txt" in got


@pytest.mark.parametrize("header", [False, True])
def test_7z_aes_password(tmp_path, header):
    arch = tmp_path / "s.7z"
    _7z(arch, {"disk.E01": DISK, "b.txt": b"x" * 10}, "hasło-ąę", header)
    for pw, code in ((None, "password-required"), ("zle", "wrong-password")):
        with pytest.raises(UnpackError) as exc:
            unpack_archive(str(arch), pw)
        assert exc.value.code == code
    assert not (unpack_folder(str(arch)) / "disk.E01").exists() and not list(unpack_folder(str(arch)).glob("*.json"))
    unpack_archive(str(arch), "hasło-ąę")
    assert (unpack_folder(str(arch)) / "disk.E01").read_bytes() == DISK


def test_7z_corrupt_member_is_dropped(tmp_path):
    arch = tmp_path / "c.7z"
    py7zr = pytest.importorskip("py7zr")
    with py7zr.SevenZipFile(arch, "w", filters=[{"id": py7zr.FILTER_COPY}]) as z:
        z.writestr(DISK, "disk.raw")
    data = bytearray(arch.read_bytes())
    data[1000:1010] = b"\xff" * 10  # inside the stored member: CRC fails after its bytes were sent
    arch.write_bytes(bytes(data))
    r = unpack_archive(str(arch))
    assert r.files[0]["error"] and "Crc" in r.files[0]["error"] and not (unpack_folder(str(arch)) / "disk.raw").exists()


def test_7z_unsafe_links_and_duplicates_skipped():
    pytest.importorskip("py7zr")
    from types import SimpleNamespace as F

    from analizator.unpack import sevenzip

    def f(name, **kw):
        base = {"is_directory": False, "is_symlink": False, "is_junction": False, "is_socket": False,
                "uncompressed": 3, "lastwritetime": None}
        return F(filename=name, **{**base, **kw})

    skipped: list[tuple[str, str]] = []
    sink = F(skip=lambda n, r: skipped.append((n, r)))
    z = F(files=[f("../evil.txt"), f("ok.txt"), f("ok.txt"), f("lnk", is_symlink=True), f("d", is_directory=True)])
    targets, meta = sevenzip._plan(z, sink)
    assert targets == ["ok.txt"] and meta == {"ok.txt": ("ok.txt", 3, None)}
    assert [n for n, _ in skipped] == ["../evil.txt", "ok.txt", "lnk"] and "link" in skipped[2][1]


@pytest.mark.parametrize("name,expect", [
    ("rar4.rar", {"test.txt": 20, "testdir/test.txt": 20}),
    ("rar5.rar", {"test.bin": 1200}),
])
def test_rar_through_worker(tmp_path, name, expect):
    _libarchive()
    arch = tmp_path / name
    arch.write_bytes((DATA / name).read_bytes())
    r = unpack_archive(str(arch))
    assert r.format == "rar" and {f["path"]: f["size"] for f in r.files} == expect
    assert all(not f["error"] for f in r.files)
    if name == "rar4.rar":
        assert (unpack_folder(str(arch)) / "test.txt").read_bytes() == b"test text document\r\n"
        assert any("link" in s["reason"] for s in r.skipped)


def test_encrypted_rar_is_reported_not_guessed(tmp_path):
    _libarchive()
    arch = tmp_path / "enc.rar"
    arch.write_bytes((DATA / "rar4_encrypted.rar").read_bytes())
    r = unpack_archive(str(arch), "whatever")
    assert r.files == [] and len(r.skipped) == 2
    assert all("encrypted" in s["reason"] for s in r.skipped)


def test_libarchive_7z_fallback_in_process(tmp_path):
    lib = _libarchive()
    from analizator.unpack import libarchive

    arch = tmp_path / "f.7z"
    _7z(arch, {"a/disk.dd": DISK})
    with open(arch, "rb") as fh:
        ms = [(m.name, m.size, m.stream.read() if m.stream else None) for m in libarchive.iter_members(fh, "7z", lib)]
    assert ms == [("a/disk.dd", len(DISK), DISK)]
    with pytest.raises(ValueError, match="rar"):
        list(libarchive.iter_members(io.BytesIO(b"Rar!\x1a\x07\x00" + bytes(64)), "rar", lib))
