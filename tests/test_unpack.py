# FILE: tests/test_unpack.py
"""T-048: archived images unpacked next to the archive through the sandboxed worker."""
import bz2
import gzip
import hashlib
import io
import json
import lzma
import os
import stat
import sys
import tarfile
import zipfile
from pathlib import Path

import pytest

from analizator import cli
from analizator.contracts.types import Artifact
from analizator.private_output import unpack_folder
from analizator.unpack import UnpackError, UnsafeName, safe_parts, single_name, unpack_archive
from analizator.unpack.writer import UnpackWriteError, UnpackWriter

pyzipper = pytest.importorskip("pyzipper")
DISK = b"\x00" * 510 + b"\x55\xaa" + os.urandom(70_000) + b"\x00" * 600_000  # > one 512 KiB chunk
ZIPCRYPTO = Path(__file__).parent / "data" / "unpack_zipcrypto.zip"  # zip -P infected, holds disk.raw
ZIPCRYPTO_SHA256 = "64cbcd7e9a314db6f948980bee9a66db47c8693902d08e0ea04b854af10cfa3d"


@pytest.mark.parametrize("name", ["a", "dir/a.E01", "x\\y\\z", "./a/./b", "zażółć.raw"])
def test_safe_parts_accepts(name):
    assert safe_parts(name)[-1] in name


@pytest.mark.parametrize("name", ["", "/etc/passwd", "\\\\srv\\x", "C:/x", "../x", "a/../../x", "a\x00b",
                                  "a\nb", "con", "dir/NUL.txt", "a:b", "x?", "dot.", "sp ", "a" * 300,
                                  "/".join(["d"] * 40), "invoice\u202etxt.exe", "a\u200bb.raw"])
def test_safe_parts_refuses(name):
    with pytest.raises(UnsafeName):
        safe_parts(name)


@pytest.mark.parametrize("arch,out", [("disk.raw.gz", "disk.raw"), ("d.DD.XZ", "d.DD"), ("x.tgz", "x.tar"),
                                      ("img.zst", "img"), ("blob", "blob.out"), (".gz", ".gz.out")])
def test_single_name(arch, out):
    assert single_name(arch) == out


def _sha(b: bytes) -> str:
    return hashlib.sha256(b).hexdigest()


def _tar(members: dict[str, bytes], link: bool = False) -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        for name, data in members.items():
            info = tarfile.TarInfo(name)
            info.size, info.mtime = len(data), 1_700_000_000
            t.addfile(info, io.BytesIO(data))
        if link:
            info = tarfile.TarInfo("evil-link")
            info.type, info.linkname = tarfile.SYMTYPE, "/etc/passwd"
            t.addfile(info)
    return buf.getvalue()


@pytest.mark.parametrize("suffix,compress", [(".gz", gzip.compress), (".bz2", bz2.compress), (".xz", lzma.compress)])
def test_single_stream(tmp_path, suffix, compress):
    arch = tmp_path / f"disk.raw{suffix}"
    arch.write_bytes(compress(DISK))
    r = unpack_archive(str(arch))
    out = unpack_folder(str(arch)) / "disk.raw"
    assert out.read_bytes() == DISK and r.unpacked == [str(out)]
    assert r.files[0]["sha256"] == _sha(DISK) and r.errors == []
    assert not os.stat(out).st_mode & (stat.S_IWUSR | stat.S_IWGRP | stat.S_IWOTH)
    man = json.loads(Path(r.manifest).read_text())
    assert man["archive_sha256"] == _sha(arch.read_bytes()) and man["files"][0]["path"] == "disk.raw"
    assert man["password_used"] is False and Path(r.manifest).name == f"disk.raw{suffix}.unpack.json"


def test_zstd(tmp_path):
    from compression import zstd

    (tmp_path / "d.img.zst").write_bytes(zstd.compress(DISK))
    result = unpack_archive(str(tmp_path / "d.img.zst"))
    assert (Path(result.out_dir) / "d.img").read_bytes() == DISK


def test_tar_gz_members_dirs_and_links(tmp_path):
    arch = tmp_path / "set.tar.gz"
    arch.write_bytes(gzip.compress(_tar({"case/disk.E01": DISK, "case/notes.txt": b"hi"}, link=True)))
    r = unpack_archive(str(arch))
    assert (unpack_folder(str(arch)) / "case" / "disk.E01").read_bytes() == DISK
    assert [f["path"] for f in r.files] == ["case/disk.E01", "case/notes.txt"]
    assert r.files[0]["mtime"] == 1_700_000_000
    assert r.skipped == [{"member": "evil-link", "reason": "link: not unpacked"}]
    assert not (unpack_folder(str(arch)) / "evil-link").exists()


def test_never_overwrites_and_refuses_traversal(tmp_path):
    arch = tmp_path / "a.zip"
    with zipfile.ZipFile(arch, "w") as z:
        z.writestr("keep.raw", b"new")
        z.writestr("../escape.raw", b"x")
        z.writestr("ok.raw", DISK)
    dest = unpack_folder(str(arch))
    dest.mkdir(mode=0o700, exist_ok=True)
    (dest / "keep.raw").write_bytes(b"old")
    r = unpack_archive(str(arch))
    assert (dest / "keep.raw").read_bytes() == b"old"
    assert not (dest.parent / "escape.raw").exists()
    errors = {f["member"]: f["error"] for f in r.files}
    assert "never overwritten" in errors["keep.raw"] and "'..'" in errors["../escape.raw"]
    assert errors["ok.raw"] is None and (dest / "ok.raw").read_bytes() == DISK
    assert r.unpacked == [str(dest / "ok.raw")]
    # a second run writes a second manifest and still overwrites nothing
    r2 = unpack_archive(str(arch))
    assert r2.manifest.endswith("a.zip.unpack-2.json") and r2.unpacked == []


def test_symlinked_folder_is_not_followed(tmp_path):
    other = tmp_path / "other"
    other.mkdir()
    (tmp_path / "in").mkdir()
    arch = tmp_path / "in" / "a.zip"
    dest = unpack_folder(str(arch))
    dest.mkdir(mode=0o700, exist_ok=True)
    (dest / "sub").symlink_to(other)
    with zipfile.ZipFile(arch, "w") as z:
        z.writestr("sub/x.raw", b"data")
    r = unpack_archive(str(arch))
    assert "not a folder" in r.files[0]["error"] and not list(other.iterdir())


def _aes(path: Path, password: bytes, members: dict[str, bytes]) -> None:
    with pyzipper.AESZipFile(path, "w", compression=zipfile.ZIP_DEFLATED, encryption=pyzipper.WZ_AES) as z:
        z.setpassword(password)
        for name, data in members.items():
            z.writestr(name, data)


def test_aes_zip_password(tmp_path):
    arch = tmp_path / "e.zip"
    _aes(arch, "hasło-ąę".encode(), {"img/disk.E01": DISK})
    with pytest.raises(UnpackError) as exc:
        unpack_archive(str(arch))
    assert exc.value.code == "password-required"
    with pytest.raises(UnpackError) as exc:
        unpack_archive(str(arch), "zle")
    assert exc.value.code == "wrong-password"
    dest = unpack_folder(str(arch))
    assert not (dest / "img").exists() and not list(dest.glob("*.json"))
    r = unpack_archive(str(arch), "hasło-ąę")
    assert (dest / "img" / "disk.E01").read_bytes() == DISK
    assert json.loads(Path(r.manifest).read_text())["password_used"] is True


def test_zipcrypto_password(tmp_path):
    arch = tmp_path / ZIPCRYPTO.name
    arch.write_bytes(ZIPCRYPTO.read_bytes())
    with pytest.raises(UnpackError) as exc:
        unpack_archive(str(arch), "nope")
    assert exc.value.code == "wrong-password"
    r = unpack_archive(str(arch), "infected")
    assert r.files[0]["sha256"] == ZIPCRYPTO_SHA256


def test_corrupt_member_leaves_no_file(tmp_path):
    arch = tmp_path / "c.zip"
    with zipfile.ZipFile(arch, "w", compression=zipfile.ZIP_DEFLATED) as z:
        z.writestr("disk.raw", DISK)
    data = bytearray(arch.read_bytes())
    data[200:260] = bytes(60)  # inside the deflate stream
    arch.write_bytes(bytes(data))
    r = unpack_archive(str(arch))
    assert r.files[0]["error"] and not (unpack_folder(str(arch)) / "disk.raw").exists()


@pytest.mark.parametrize("fmt", ["7z", "rar"])
def test_truncated_7z_rar_fail_cleanly(tmp_path, fmt):  # T-048b: decoded now, see test_unpack_7z_rar.py
    magic = b"7z\xbc\xaf\x27\x1c" if fmt == "7z" else b"Rar!\x1a\x07\x00"
    (tmp_path / f"a.{fmt}").write_bytes(magic + bytes(100))
    with pytest.raises(UnpackError, match="unpack worker failed"):
        unpack_archive(str(tmp_path / f"a.{fmt}"))


def _data(seq, off, data, last=False, name="x", **kw):
    import base64

    return Artifact("worker.unpack", "unpack_data", name, None,
                    {"seq": seq, "offset": off, "b64": base64.b64encode(data).decode(), "last": last, **kw})


def test_writer_rejects_a_hostile_stream(tmp_path):
    w = UnpackWriter(str(tmp_path), "single")
    w.feed(_data(1, 0, b"ab"))
    with pytest.raises(UnpackWriteError):
        w.feed(_data(1, 5, b"cd"))  # gap
    w = UnpackWriter(str(tmp_path), "single")
    w.feed(_data(2, 0, b"ab", last=True, name="y"))
    with pytest.raises(UnpackWriteError):
        w.feed(_data(1, 0, b"ab", name="z"))  # out of order
    w = UnpackWriter(str(tmp_path), "single", max_total=3)
    with pytest.raises(UnpackWriteError):
        w.feed(_data(1, 0, b"abcd", name="big"))
    w.close()
    assert not (tmp_path / "big").exists()


def test_cli_unpack_with_password_and_case(tmp_path, monkeypatch, capsys):
    arch = tmp_path / "ev" / "e.zip"
    arch.parent.mkdir()
    _aes(arch, b"pw", {"disk.raw": DISK})
    case = tmp_path / "case.noindex"
    monkeypatch.setenv("ARCH_PW", "pw")
    rc = cli.main(["unpack", str(arch), "--password-env", "ARCH_PW", "--json", "--case", str(case),
                   "--examiner", "t"])
    out = json.loads(capsys.readouterr().out)
    assert rc == 0 and out["unpacked"] == [str(unpack_folder(str(arch)) / "disk.raw")]
    log = (case / "audit.jsonl").read_text() if (case / "audit.jsonl").exists() else ""
    assert '"unpack"' in log and "pw" not in log.replace('"password_used"', "")
    monkeypatch.setenv("ARCH_PW", "bad")
    rc = cli.main(["unpack", str(arch), "--password-env", "ARCH_PW"])
    assert rc == 1 and "wrong-password" in capsys.readouterr().err


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permissions")
def test_parent_never_sees_a_path_from_the_archive(tmp_path):
    arch = tmp_path / "t.tar"
    arch.write_bytes(_tar({"/abs/disk.raw": b"x", "fine.raw": b"y"}))
    r = unpack_archive(str(arch))
    # tarfile keeps the leading '/', which safe_parts refuses
    assert [f["path"] for f in r.files] == [None, "fine.raw"]
