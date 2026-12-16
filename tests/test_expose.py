# FILE: tests/test_expose.py
"""T-070: read-only exposure of decoded evidence (worker serve channel, FUSE files)."""
import errno
import hashlib
import importlib.util
import os
import shutil
import struct
import subprocess
import sys
import time

import pytest

from analizator.contracts.types import Partition
from analizator.expose import DirectSource, SourceError, Window, WorkerSource
from analizator.expose_fuse import mount_options

DATA = os.path.join(os.path.dirname(__file__), "data")
needs_fuse = pytest.mark.skipif(importlib.util.find_spec("mfusepy") is None, reason="mfusepy not installed")


def test_mount_options_are_read_only_everywhere():
    for plat in ("linux", "darwin", "win32"):
        assert mount_options(plat)["ro"] is True
    lin, mac = mount_options("linux"), mount_options("darwin")
    assert lin["noexec"] and lin["nosuid"] and lin["nodev"] and "nobrowse" not in lin
    assert mac["nobrowse"] and mac["noappledouble"] and mac["noexec"]


class Img:
    def __init__(self, data):
        self.data = data

    def read_at(self, off, n):
        return self.data[off:off + n]


def test_direct_and_window_sources():
    data = os.urandom(10_000)
    d = DirectSource(Img(data), Partition(1, 1000, 5000, "x", ""))
    assert d.read(0, 10) == data[1000:1010] and d.read(4995, 100) == data[5995:6000] and d.read(6000, 1) == b""
    w = Window(d, 100, 50)
    assert w.read(40, 100) == data[1140:1150] and w.size == 50


@pytest.mark.integration
@pytest.mark.skipif(importlib.util.find_spec("pyewf") is None, reason="libewf-python not installed")
def test_worker_source_serves_decoded_e01_in_sandbox():
    from analizator.fsbackend import WorkerFs
    from analizator.isolated import open_evidence

    with open_evidence(os.path.join(DATA, "ext2.E01")) as img:
        size = img.info().size
        src = WorkerSource(WorkerFs(img, Partition(0, 0, size, "whole", "")), size)
        try:
            whole = b"".join(src.read(off, 300_000) for off in range(0, size, 300_000))
            assert hashlib.md5(whole).hexdigest() == "196066add11fb71c4c49cf1bb50d6d24"
            assert src.read(size - 3, 100) == whole[-3:] and src.read(size, 10) == b""
            assert src.bytes_served == size + 3
        finally:
            src.close()
        with pytest.raises(SourceError):
            src.read(0, 10)  # the worker stopped


class FakeFs:
    """A misbehaving worker: answers with the wrong offset."""
    on_view_size = None

    def serve(self, next_request, sink):
        from analizator.contracts.types import Artifact

        self.on_view_size(100)
        while (cmd := next_request()) is not None:
            sink(Artifact("worker.fs", "image_chunk", "/", None, {"offset": (cmd >> 20) + 1, "b64": "AAAA"}))
        return []


def test_worker_source_rejects_unexpected_chunks():
    src = WorkerSource(FakeFs(), 100)
    with pytest.raises(SourceError, match="unexpected chunk"):
        src.read(0, 10)
    src.close()


@needs_fuse
def test_operations_refuse_writes():
    import mfusepy

    from analizator.expose_fuse import build_ops

    ops = build_ops(mfusepy, {"x.raw": DirectSource(Img(b"abc"), Partition(0, 0, 3, "w", ""))}, 0)
    assert ops.getattr("/x.raw")["st_size"] == 3 and ops.read("/x.raw", 10, 1, 0) == b"bc"
    assert ops.readdir("/", 0) == [".", "..", "x.raw"]
    for call in (lambda: ops.open("/x.raw", os.O_RDWR), lambda: ops.write("/x.raw", b"z", 0, 0),
                 lambda: ops.create("/n", 0o644), lambda: ops.unlink("/x.raw"), lambda: ops.truncate("/x.raw", 0)):
        with pytest.raises(mfusepy.FuseOSError) as exc:
            call()
        assert exc.value.errno == errno.EROFS
    with pytest.raises(mfusepy.FuseOSError):
        ops.getattr("/nope")


def _mounted(mnt, proc, timeout=20.0):
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if os.path.ismount(mnt):
            return True
        if proc.poll() is not None:
            return False
        time.sleep(0.1)
    return False


def _umount(mnt, proc):
    subprocess.run([shutil.which("fusermount3") or "fusermount", "-u", mnt], check=False, capture_output=True)
    proc.wait(timeout=30)


def _expose(args, mnt):
    if not (os.path.exists("/dev/fuse") and (shutil.which("fusermount3") or shutil.which("fusermount"))):
        pytest.skip("FUSE not available")
    proc = subprocess.Popen([sys.executable, "-m", "analizator", "expose", *args, mnt],
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    if not _mounted(mnt, proc):
        _umount(mnt, proc)
        pytest.skip(f"cannot mount FUSE here: {proc.stderr.read().decode()[-300:]}")
    return proc


@pytest.mark.integration
@needs_fuse
@pytest.mark.skipif(sys.platform != "linux", reason="FUSE test runs on Linux")
def test_expose_raw_with_partitions_read_only(tmp_path):
    data = bytearray(64 * 512)
    data[446 + 4] = 0x83
    struct.pack_into("<II", data, 446 + 8, 8, 16)
    data[510:512] = b"\x55\xaa"
    data[8 * 512:24 * 512] = os.urandom(16 * 512)
    img = tmp_path / "disk.dd"
    img.write_bytes(bytes(data))
    mnt = str(tmp_path / "mnt")
    os.mkdir(mnt)
    case = str(tmp_path / "case.noindex")
    proc = _expose([str(img), "--case", case], mnt)
    try:
        assert sorted(os.listdir(mnt)) == ["disk.p1.raw", "disk.raw"]
        assert open(os.path.join(mnt, "disk.raw"), "rb").read() == bytes(data)
        assert open(os.path.join(mnt, "disk.p1.raw"), "rb").read() == bytes(data[8 * 512:24 * 512])
        opts = next(line.split()[3] for line in open("/proc/self/mounts") if line.split()[1] == mnt)
        assert {"ro", "nosuid", "nodev", "noexec"} <= set(opts.split(","))
        for mode in ("r+b", "ab"):
            with pytest.raises(OSError) as exc:
                open(os.path.join(mnt, "disk.raw"), mode)
            assert exc.value.errno == errno.EROFS
        with pytest.raises(OSError):
            open(os.path.join(mnt, "new"), "wb")
    finally:
        _umount(mnt, proc)
    assert img.read_bytes() == bytes(data)
    import json

    actions = [json.loads(x)["event"]["action"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert actions == ["expose_start", "expose_stop"]


@pytest.mark.integration
@needs_fuse
@pytest.mark.skipif(sys.platform != "linux", reason="FUSE test runs on Linux")
def test_expose_decrypted_bitlocker(tmp_path):
    pytest.importorskip("cryptography")
    from tests.bitlocker_build import build
    from tests.test_bitlocker import RK

    plain = os.urandom(200 * 1024)
    img = tmp_path / "bl.raw"
    img.write_bytes(build(plain, {"recovery": RK}).image)
    mnt = str(tmp_path / "mnt")
    os.mkdir(mnt)
    os.environ["RK_T070"] = RK
    try:
        proc = _expose([str(img), "--partition", "0", "--recovery-key-env", "RK_T070", "--legal-basis", "test"],
                       mnt)
    finally:
        del os.environ["RK_T070"]
    try:
        assert os.listdir(mnt) == ["bl.p0.raw"]
        assert open(os.path.join(mnt, "bl.p0.raw"), "rb").read()[:len(plain)] == plain
    finally:
        _umount(mnt, proc)


def test_mountpoint_must_be_empty_dir(tmp_path):
    from analizator.commands_expose import _check_mountpoint

    (tmp_path / "f").write_text("x")
    for bad in (str(tmp_path), str(tmp_path / "f")):
        with pytest.raises(ValueError):
            _check_mountpoint(bad)
