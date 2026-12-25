"""T-037b: container decoders fed through the parent's FileSetHandler, as inside the worker."""
import gzip
import hashlib
import os
from pathlib import Path

import pytest

from analizator.imageio import dmg as d
from analizator.imageio import open_image, sniff
from analizator.ipc.messages import (
    PARENT_TO_WORKER,
    WORKER_TO_PARENT,
    ProtocolError,
    ReadRequest,
    Stat,
    StatResult,
    decode,
    encode,
)
from analizator.worker.container import Window, open_container
from analizator.worker.evidence import EvidenceReadError, EvidenceReadHandler, FileSetHandler
from tests.dmg_build import build
from tests.test_imageio_sparsebundle import bundle

DATA = Path(__file__).parent / "data"


class Loop:
    """Channel stand-in: the worker's read/stat go straight to the parent's handler."""

    def __init__(self, handler):
        self.h, self.n = handler, 0

    def read(self, offset, length, file=0):
        self.n += 1
        return self.h(ReadRequest(self.n, offset, length, file))

    def stat(self, file):
        return self.h.stat(file)


def _gunzip(tmp_path, name):
    p = tmp_path / name[:-3]
    p.write_bytes(gzip.decompress((DATA / name).read_bytes()))
    return str(p)


def _same(path, kind, **options):
    h = FileSetHandler(kind, path)
    with open_image(path) as ref:
        img = open_container(Loop(h), kind, **options)
        size = ref.info().size
        assert img.info().size == size
        assert hashlib.sha256(img.read_at(0, size)).digest() == hashlib.sha256(ref.read_at(0, size)).digest()
        win = Window(img, 512, size - 1024)
        assert win.read_at(0, 100) == ref.read_at(512, 100)
        assert win.read_at(size - 1100, 500) == ref.read_at(size - 588, 76)
    h.close()


@pytest.mark.parametrize("name", ["image.vhd.gz", "ext2.vmdk.gz", "ext2_stream.vmdk.gz", "ext2.qcow2.gz",
                                  "ext2_zstd.qcow2.gz", "ext2.vhdx.gz", "hfsplus.sparseimage.gz"])
def test_container_decoded_from_served_bytes_matches_parent_reader(tmp_path, name):
    path = _gunzip(tmp_path, name)
    _same(path, sniff(path))


def test_dmg_and_sparsebundle_through_file_set(tmp_path):
    raw = os.urandom(512 * 8)
    p = tmp_path / "x.dmg"
    p.write_bytes(build([(0, [(d.ZLIB, raw[:2048]), (d.RAW, raw[2048:])])]))
    _same(str(p), "dmg")
    data = os.urandom(5000) + bytes(3000) + os.urandom(2192)
    _same(bundle(tmp_path / "b.sparsebundle", data, 4096), "sparsebundle")


def test_file_set_bounds(tmp_path):
    p = tmp_path / "f.vhd"
    p.write_bytes(b"x" * 100)
    h = FileSetHandler("vhd", str(p))
    assert h(ReadRequest(1, 90, 50)) == b"x" * 10 and h(ReadRequest(2, 500, 10)) == b""
    assert h.stat(0) == 100
    with pytest.raises(EvidenceReadError, match="out of range"):
        h(ReadRequest(3, 0, 1, 1))
    with pytest.raises(ValueError, match="container kind"):
        FileSetHandler("raw", str(p))
    with pytest.raises(EvidenceReadError, match="single file"):
        EvidenceReadHandler(10, lambda o, n: b"")(ReadRequest(1, 0, 1, 2))


def test_sparsebundle_file_set_numbering(tmp_path):
    root = bundle(tmp_path / "b.sparsebundle", os.urandom(4096 * 3), 4096)
    h = FileSetHandler("sparsebundle", root)
    assert h.stat(0) == os.path.getsize(os.path.join(root, "Info.plist"))
    assert h.stat(1) is None and h.stat(2 + 2) == 4096 and h.stat(2 + 3) is None
    assert h(ReadRequest(1, 0, 4, 2 + 1)) == open(os.path.join(root, "bands", "1"), "rb").read(4)


def test_protocol_file_field_and_stat_messages():
    r = ReadRequest(7, 0, 10, 5)
    assert decode(encode(r), WORKER_TO_PARENT) == r
    assert "file" not in encode(ReadRequest(1, 0, 1))
    assert decode(encode(Stat(2, 9)), WORKER_TO_PARENT) == Stat(2, 9)
    for res in (StatResult(2, 123), StatResult(3, None)):
        assert decode(encode(res), PARENT_TO_WORKER) == res
    with pytest.raises(ProtocolError):
        decode(encode(StatResult(1, 5)), WORKER_TO_PARENT)  # the worker cannot forge parent replies
    with pytest.raises(ProtocolError):
        decode({**encode(r), "file": -1}, WORKER_TO_PARENT)
    with pytest.raises(ProtocolError):
        decode({**encode(r), "file": 1 << 60}, WORKER_TO_PARENT)


def test_ewf_adaptive_cache_preserves_decoded_image():
    pytest.importorskip("pyewf")
    for size in (256 << 10, 128 << 20):
        _same(str(DATA / "ext2.E01"), "e01", ewf_cache_bytes=size)
