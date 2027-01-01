"""Scan-engine boundaries, including an error after the header has arrived."""
import hashlib

import pytest

from analizator import scan_classification as scan
from analizator.contracts.types import FileEntry
from analizator.native_core import kernel


@pytest.mark.skipif(not kernel("hash_prefix"), reason="requires scan engine 0.14")
@pytest.mark.parametrize("short", [True, False])
def test_one_native_pass_for_mixed_buffers(monkeypatch, short):
    body = b"%PDF-" + bytes(range(256)) * 8192
    calls = []

    class Reader:
        def stream_chunks(self, path, size, chunk):
            calls.append(path)
            yield memoryview(body)[:5]
            yield bytearray(body[5:chunk])
            if not short:
                yield body[chunk:2 * chunk]
                yield body[2 * chunk:]

    monkeypatch.setattr(scan, "_platform_hashes", lambda *_: pytest.fail("unexpected fallback"))
    entry = FileEntry("/e.pdf", 1, "file", len(body))
    errors = []
    packet = scan.unpack(scan.read(Reader(), entry, None, errors), None)
    assert calls == [entry.path] and packet.prefix == body[:512]
    if short:
        assert packet.digest is None and packet.read_error and "short read" in errors[0]
    else:
        assert not errors and packet.digest and packet.digest.sha256 == hashlib.sha256(body).hexdigest()


def test_fat16_scan(tmp_path):
    pytest.importorskip("pytsk3")
    from analizator.contracts.types import Partition
    from analizator.fs import TskFileSystem
    from analizator.imageio.raw import RawImage
    from scripts.scan_fixture import synthetic

    image, expected = synthetic()
    path = tmp_path / "fixture.raw"
    path.write_bytes(image)
    errors = []
    actual = {}
    with RawImage(str(path)) as source:
        fs = TskFileSystem(source, Partition(0, 0, len(image), "none", ""))
        for entry in fs.walk():
            if entry.path in expected:
                assert entry.path not in actual
                packet = scan.unpack(scan.read(fs, entry, None, errors), None)
                assert packet.digest and packet.prefix
                actual[entry.path] = packet.digest.sha256
        assert not errors and not fs.errors
    assert actual == {name: item.sha256 for name, item in expected.items()}
