import os
import sys
import textwrap
from types import SimpleNamespace

import pytest

from analizator.ipc.messages import MAX_READ, ReadRequest
from analizator.worker.evidence import (
    EvidenceReadError,
    EvidenceReadHandler,
    file_handler,
    image_handler,
)
from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker

posix_only = pytest.mark.skipif(sys.platform == "win32", reason="POSIX workers only (T-012e3)")
# The OS sandbox (Linux: Landlock, macOS: Seatbelt, T-038) refuses to create the file.
DENIED = "PermissionError"
SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src"))
DATA = bytes(range(256)) * 16


def req(offset, length, ident=1):
    return ReadRequest(ident, offset, length)


class FakeImage:
    def __init__(self, data):
        self.data, self.reads = data, []

    def info(self):
        return SimpleNamespace(size=len(self.data))

    def read_at(self, offset, size):
        self.reads.append((offset, size))
        return self.data[offset:offset + size]


class FakeFs:
    def __init__(self, files):
        self.files = files

    def stat(self, path):
        if path not in self.files:
            raise FileNotFoundError(path)
        content = self.files[path]
        return SimpleNamespace(kind="dir" if content is None else "file", size=len(content or b""))

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def test_image_handler_serves_bytes_and_counts():
    h = image_handler(FakeImage(DATA))
    assert h(req(0, 4)) == DATA[:4] and h(req(10, 3)) == DATA[10:13]
    assert h.requests == 2 and h.bytes_served == 7 and h.size == len(DATA)


def test_reads_up_to_the_last_byte_and_zero_length_at_the_end():
    h = image_handler(FakeImage(DATA))
    assert h(req(len(DATA) - 4, 4)) == DATA[-4:]
    assert h(req(len(DATA), 0)) == b"" and h(req(5, 0)) == b""


@pytest.mark.parametrize("offset,length", [
    (len(DATA) - 3, 4), (len(DATA), 1), (len(DATA) + 1, 0), (10**12, 1), (-1, 4), (0, -1),
])
def test_out_of_range_reads_are_rejected(offset, length):
    img = FakeImage(DATA)
    h = image_handler(img)
    with pytest.raises(EvidenceReadError):
        h(req(offset, length))
    assert img.reads == []


def test_max_read_is_enforced_and_cannot_exceed_protocol_limit():
    h = image_handler(FakeImage(b"x" * (3 * 1024)), max_read=1024)
    assert len(h(req(0, 1024))) == 1024
    with pytest.raises(EvidenceReadError):
        h(req(0, 1025))
    with pytest.raises(ValueError):
        EvidenceReadHandler(10, lambda o, n: b"", max_read=MAX_READ + 1)


def test_window_hides_the_rest_of_the_image_and_rebases_offsets():
    img = FakeImage(DATA)
    h = image_handler(img, offset=100, length=50)
    assert h(req(0, 4)) == DATA[100:104] and img.reads == [(100, 4)]
    assert h(req(46, 4)) == DATA[146:150]
    with pytest.raises(EvidenceReadError):
        h(req(47, 4))
    with pytest.raises(ValueError):
        image_handler(img, offset=len(DATA) - 10, length=11)
    with pytest.raises(ValueError):
        image_handler(img, offset=-1)


def test_wrong_length_from_the_source_is_an_error():
    for returned in (9, 15):
        h = EvidenceReadHandler(100, lambda o, n, k=returned: b"x" * k)
        with pytest.raises(EvidenceReadError, match="different number of bytes"):
            h(req(0, 10))
        assert h.bytes_served == 0


def test_file_handler_reads_one_regular_file_only():
    fs = FakeFs({"/a": b"hello world", "/d": None})
    h = file_handler(fs, "/a")
    assert h.size == 11 and h(req(6, 5)) == b"world"
    with pytest.raises(EvidenceReadError):
        h(req(6, 6))
    with pytest.raises(EvidenceReadError, match="regular"):
        file_handler(fs, "/d")
    with pytest.raises(FileNotFoundError):
        file_handler(fs, "/missing")


HEAD = """
import os, sys
from analizator.ipc.frames import read_frame, write_frame
from analizator.ipc.messages import *
from analizator.contracts.types import Artifact

def say(out, msg):
    write_frame(out, encode(msg))

def ask(inp, out, ident, offset, length):
    say(out, ReadRequest(ident, offset, length))
    return decode(read_frame(inp), PARENT_TO_WORKER)
"""


def go(tmp_path, name, body, handler, **limits):
    (tmp_path / f"{name}.py").write_text(HEAD + textwrap.dedent(body))
    path = [str(tmp_path), SRC, *[p for p in sys.path if p]]
    return run_worker(name, Limits(wall_seconds=20.0, cpu_seconds=20, **limits), handler,
                      extra_pythonpath=path)


@posix_only
def test_worker_reads_valid_ranges_and_gets_errors_for_invalid_ones(tmp_path):
    img = FakeImage(DATA)
    body = """
    def main(inp, out):
        say(out, Hello("w", "1"))
        a = ask(inp, out, 1, 0, 4)
        b = ask(inp, out, 2, 4, 4)
        bad = ask(inp, out, 3, 1 << 40, 4)
        say(out, ArtifactMsg(Artifact("w", "k", "/p", None, {"a": a.data.hex(), "b": b.data.hex(),
                                                            "bad": type(bad).__name__}, ())))
        say(out, ErrorMsg(None, "bad:" + bad.message))
        say(out, Done(1))
        return 0
    """
    handler = image_handler(img)
    res = go(tmp_path, "w_ranges", body, handler)
    assert res.status == "ok"
    assert res.artifacts[0].data == {"a": DATA[:4].hex(), "b": DATA[4:8].hex(), "bad": "ErrorMsg"}
    assert res.errors == ("bad:read failed: EvidenceReadError",)
    assert handler.requests == 3 and handler.bytes_served == 8
    assert img.reads == [(0, 4), (4, 4)]


@posix_only
def test_worker_is_not_given_the_image_path_or_descriptor(tmp_path, tmp_path_factory):
    image = tmp_path_factory.mktemp("evidence") / "evidence.img"  # not beneath the worker's sys.path
    image.write_bytes(DATA)
    st = image.stat()
    fh = open(image, "rb")  # parent keeps the image open while the worker runs
    try:
        class FileImage:
            def info(self):
                return SimpleNamespace(size=len(DATA))

            def read_at(self, offset, size):
                fh.seek(offset)
                return fh.read(size)

        body = f"""
        IMG, DEV, INO = {str(image)!r}, {st.st_dev}, {st.st_ino}
        def main(inp, out):
            say(out, Hello("w", "1"))
            seen = " ".join(sys.argv) + " " + " ".join(os.environ.values())
            fds = []
            for fd in range(256):  # fstat works under Landlock, /proc listing does not
                try:
                    s = os.fstat(fd)
                except OSError:
                    continue
                fds.append((s.st_dev, s.st_ino))
            say(out, ErrorMsg(None, "leak" if IMG in seen or (DEV, INO) in fds else "clean"))
            try:
                open(IMG, "rb").close()
                opened = "opened"
            except OSError as exc:
                opened = type(exc).__name__
            say(out, ErrorMsg(None, opened))
            say(out, ErrorMsg(None, "data=" + ask(inp, out, 1, 0, 4).data.hex()))
            say(out, Done())
            return 0
        """
        res = go(tmp_path, "w_nopath", body, image_handler(FileImage()))
    finally:
        fh.close()
    # The OS sandbox (Landlock, Seatbelt) denies opening the evidence by path.
    opened = "PermissionError"
    assert res.status == "ok" and res.errors == ("clean", opened, "data=" + DATA[:4].hex())


@posix_only
def test_worker_cannot_write_to_disk(tmp_path):
    target = tmp_path / "dump.bin"
    body = f"""
    def main(inp, out):
        say(out, Hello("w", "1"))
        data = ask(inp, out, 1, 0, 64).data
        try:
            with open({str(target)!r}, "wb") as fh:
                fh.write(data)
                fh.flush()
        except OSError as exc:
            say(out, ErrorMsg(None, type(exc).__name__))
        say(out, Done())
        return 0
    """
    res = go(tmp_path, "w_dump", body, image_handler(FakeImage(DATA)))
    assert res.status == "ok" and res.errors == (DENIED,)
    assert not target.exists() or target.stat().st_size == 0


@pytest.mark.skipif(not hasattr(os, "pread"), reason="position-independent reads")
@pytest.mark.parametrize("container", [False, True])
def test_parallel_feeds_share_safe_descriptors_without_serializing(tmp_path, monkeypatch, container):
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier, Lock

    from analizator.imageio.raw import RawImage
    from analizator.parallel_digests import FeedHandler
    from analizator.worker.evidence import FileSetHandler

    source = tmp_path / "source.raw"
    source.write_bytes(DATA)
    rendezvous = Barrier(2, timeout=3)
    pread = os.pread

    def synchronized(fd, size, offset):
        rendezvous.wait()
        return pread(fd, size, offset)

    image = FileSetHandler("vhd", str(source)) if container else RawImage(str(source))
    lock = Lock()
    try:
        # Use the actual RawImage partition window or fixed container descriptors.
        feeds = [FeedHandler(image if container else image_handler(image, offset=128, length=512), lock)
                 for _ in range(2)]
        monkeypatch.setattr(os, "pread", synchronized)
        with ThreadPoolExecutor(2) as pool:
            a = pool.submit(feeds[0], req(7, 5))
            b = pool.submit(feeds[1], req(44, 13))
            base = 0 if container else 128
            assert a.result() == DATA[base + 7:base + 12]
            assert b.result() == DATA[base + 44:base + 57]
        assert [(f.requests, f.bytes_served) for f in feeds] == [(1, 5), (1, 13)]
    finally:
        image.close()


def test_unknown_source_keeps_shared_read_lock():
    from threading import Lock

    from analizator.parallel_digests import FeedHandler

    lock = Lock()
    source = FeedHandler(EvidenceReadHandler(1, lambda _off, _size: b"x" if lock.locked() else b""), lock)
    assert source(req(0, 1)) == b"x"
