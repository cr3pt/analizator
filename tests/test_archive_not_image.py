# FILE: tests/test_archive_not_image.py
"""Archives and compressed files given as evidence: a clear message, never a worker crash."""
import bz2
import gzip
import io
import lzma
import tarfile
import zipfile

import pytest

from analizator.imageio import NotADiskImage, archive_format, open_image, sniff
from analizator.imageio.archive import HEAD_BYTES
from analizator.isolated import open_evidence

DISK = b"\x00" * 446 + b"\x00" * 64 + b"\x55\xaa" + b"\x00" * 4096


def _tar() -> bytes:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w") as t:
        info = tarfile.TarInfo("disk.raw")
        info.size = len(DISK)
        t.addfile(info, io.BytesIO(DISK))
    return buf.getvalue()


def _zip() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("disk.raw", DISK)
    return buf.getvalue()


SAMPLES = {
    "gzip": gzip.compress(DISK),
    "bzip2": bz2.compress(DISK),
    "xz": lzma.compress(DISK),
    "zip": _zip(),
    "tar": _tar(),
    "zstd": b"\x28\xb5\x2f\xfd" + b"\x00" * 600,
    "7z": b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00" * 600,
    "lz4": b"\x04\x22\x4d\x18" + b"\x00" * 600,
    "rar": b"Rar!\x1a\x07\x01\x00" + b"\x00" * 600,
}


@pytest.mark.parametrize("name", sorted(SAMPLES))
def test_archive_is_named_and_refused(tmp_path, name):
    p = tmp_path / f"evidence.{name}"
    p.write_bytes(SAMPLES[name])
    assert archive_format(SAMPLES[name][:HEAD_BYTES]) == name
    assert sniff(str(p)) == "archive"
    with pytest.raises(NotADiskImage, match=f"is a {name} archive, not a disk image: decompress it first"):
        open_image(str(p))
    with pytest.raises(NotADiskImage, match=name):
        open_evidence(str(p))  # refused in the parent, before any worker starts


def test_disk_images_are_not_archives():
    assert archive_format(DISK[:HEAD_BYTES]) is None
    apfs = b"\x1f\x8b\x08\x00" + b"\x00" * 28 + b"NXSB" + b"\x00" * 476  # checksum happens to look like gzip
    assert archive_format(apfs) is None
    assert archive_format(b"\x1f\x8b\x08\xe0" + b"\x00" * 508) is None  # reserved gzip flags set
    assert archive_format(b"BZh9" + b"\x00" * 508) is None  # no bzip2 block magic


def test_wizard_rejects_archive_at_validation(tmp_path):
    from analizator.gui.wizard_plan import check_image

    p = tmp_path / "spot.raw.gz"
    p.write_bytes(SAMPLES["gzip"])
    with pytest.raises(ValueError, match="gzip archive, not a disk image"):
        check_image(str(p))
    raw = tmp_path / "spot.raw"
    raw.write_bytes(DISK)
    assert check_image(str(raw)) == "raw"
