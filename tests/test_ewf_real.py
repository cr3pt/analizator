"""Media-level checks for generated E01 and opt-in external disk images."""
import gzip
import hashlib
import os
import random
from contextlib import ExitStack, closing
from pathlib import Path

import pytest

from analizator.hashing import hash_image
from analizator.imageio import EwfImage, open_image, sniff
from analizator.imageio.blob import FileBlob
from analizator.imageio.ewf_writer import EwfWriter

pytestmark = pytest.mark.integration


def test_segment_edges_and_reverse_seeks(tmp_path):
    pyewf = pytest.importorskip("pyewf")
    path = str(tmp_path / "segments.E01")
    media = random.Random(261).randbytes(3 << 20) + bytes(512)
    writer = EwfWriter(path, len(media), segment_size=1 << 20)
    boundaries = []
    for pos in range(0, len(media), writer.chunk):
        before = len(writer.segments)
        writer.write(media[pos:pos + writer.chunk])
        if len(writer.segments) != before:
            boundaries.append(pos)
    md5, sha1 = hashlib.md5(media).hexdigest(), hashlib.sha1(media).hexdigest()
    names = writer.finish(md5, sha1)
    assert len(names) >= 3 and len(boundaries) == len(names) - 1
    assert list(pyewf.glob(path)) == names

    with ExitStack() as stack:
        blobs = [stack.enter_context(closing(FileBlob(name))) for name in names]
        direct = stack.enter_context(open_image(path))
        assert isinstance(direct, EwfImage)
        via_blobs = stack.enter_context(EwfImage(blobs))
        for image in (direct, via_blobs):
            assert image.info().size == len(media)
            assert hash_image(image).sha256 == hashlib.sha256(media).hexdigest()
            assert image.stored_hashes() == {"md5": md5, "sha1": sha1}
            for offset in reversed(boundaries):
                assert image.read_at(offset - 513, 1026) == media[offset - 513:offset + 513]
            assert image.read_at(len(media) - 513, 1024) == media[-513:]
            assert image.read_at(len(media), 1) == b""


def test_same_ext2_media_in_ewf_and_vhdx(tmp_path):
    pytest.importorskip("pyewf")
    samples = Path(__file__).parent / "data"
    disk = tmp_path / "ext2.vhdx"
    disk.write_bytes(gzip.decompress((samples / "ext2.vhdx.gz").read_bytes()))
    # Independent qemu-img reference from test_imageio_vhdx.py.
    expected = "a6c2f0e39afe6c6ab432ca5465349fcefe8dc944398e97b2d957d3f89dbb5d80"
    with open_image(str(samples / "ext2.E01")) as ewf, open_image(str(disk)) as vhdx:
        assert ewf.info().size == vhdx.info().size == 4 << 20
        assert hash_image(ewf).sha256 == hash_image(vhdx).sha256 == expected
        for offset in ((4 << 20) - 17, (1 << 20) - 7, 32767, 511, 0):
            block = ewf.read_at(offset, 4097)
            assert len(block) == min(4097, (4 << 20) - offset)
            assert block == vhdx.read_at(offset, 4097)


@pytest.mark.parametrize("kind", ["e01", "ex01", "vhd", "vhdx"])
def test_reference_media(kind):
    key = "ANALIZATOR_TEST_" + kind.upper()
    path = os.environ.get(key)
    digest = os.environ.get(key + "_SHA256")
    if not path and not digest:
        pytest.skip(f"set {key} and {key}_SHA256")
    assert path and digest, f"set both {key} and {key}_SHA256"
    assert len(digest) == 64 and len(bytes.fromhex(digest)) == 32
    assert sniff(path) == kind
    if kind in ("e01", "ex01"):
        pyewf = pytest.importorskip("pyewf")
        count = os.environ.get(key + "_SEGMENTS")
        if count is not None:
            assert len(pyewf.glob(path)) == int(count) >= 1
    with open_image(path) as image:
        info = image.info()
        assert info.format == kind and info.size > 0
        assert info.sector_size in (512, 4096)
        first = image.read_at(0, info.sector_size)
        hashes = hash_image(image)
        assert hashes.sha256 == digest.lower()
        assert image.read_at(info.size, 1) == b""
        assert image.read_at(0, info.sector_size) == first
        if isinstance(image, EwfImage):
            for algo, value in image.stored_hashes().items():
                assert getattr(hashes, algo) == value
