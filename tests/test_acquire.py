# FILE: tests/test_acquire.py
import errno
import hashlib
import io
import json
import os
import shutil
import stat
import subprocess
import sys

import pytest

from analizator import acquire as aq
from analizator.cli import main
from analizator.hashing import Digests

DATA = bytes(range(256)) * 4096 + b"tail"  # 1 MiB + 4 bytes, not sector aligned


def sha(b):
    return hashlib.sha256(b).hexdigest()


def test_acquire_file_hashes_readonly_and_exclusive(tmp_path):
    src, out = tmp_path / "src.bin", str(tmp_path / "img.dd")
    src.write_bytes(DATA)
    seen = []
    res = aq.acquire(str(src), out, chunk=64 * 1024, progress=seen.append)
    assert open(out, "rb").read() == DATA and res.digests.sha256 == sha(DATA) and res.verified is True
    assert res.digests.md5 == hashlib.md5(DATA).hexdigest() and res.size == len(DATA)
    assert seen[-1] == len(DATA) and res.bad_sector_count == 0 and res.source_mounted is None
    assert stat.S_IMODE(os.stat(out).st_mode) == (0o444 if os.name == "nt" else 0o400)
    with pytest.raises(FileExistsError):
        aq.acquire(str(src), out)
    with pytest.raises(ValueError, match="regular file or a block"):
        aq.acquire(str(tmp_path), str(tmp_path / "x.dd"))


def faulty(data, bad_sectors, sector=512, err=errno.EIO):
    def read(off, n):
        for s in range(off // sector, (off + n + sector - 1) // sector):
            if s in bad_sectors:
                raise OSError(err, "media error")
        return data[off : off + n]
    return read


def test_bad_sectors_zero_filled_and_logged():
    res = aq.AcquireResult("s", "o", len(DATA), 512, Digests(0, "", "", ""))
    out = io.BytesIO()
    d = aq.copy(faulty(DATA, {3, 10, 2048}), len(DATA), 512, out, res, chunk=8192)
    expected = bytearray(DATA)
    for s in (3, 10, 2048):
        expected[s * 512 : s * 512 + 512] = bytes(min(512, len(DATA) - s * 512))
    assert out.getvalue() == bytes(expected) and d.sha256 == sha(bytes(expected))
    assert res.bad_sectors == [3, 10, 2048] and res.bad_sector_count == 3


def test_other_errors_abort_and_leave_incomplete_marker(tmp_path):
    res = aq.AcquireResult("s", "o", len(DATA), 512, Digests(0, "", "", ""))
    with pytest.raises(PermissionError):
        aq.copy(faulty(DATA, {1}, err=errno.EACCES), len(DATA), 512, io.BytesIO(), res)
    src, out = tmp_path / "s.bin", str(tmp_path / "o.dd")
    src.write_bytes(DATA)

    def stop(n):
        raise KeyboardInterrupt

    with pytest.raises(KeyboardInterrupt):
        aq.acquire(str(src), out, chunk=4096, progress=stop)
    assert not os.path.exists(out) and os.path.exists(out + ".incomplete")


def test_mounted_reads_mountinfo(tmp_path):
    mi = tmp_path / "mountinfo"
    mi.write_text("36 35 7:3 / /mnt rw - ext4 /dev/loop3 rw\n")
    assert aq.mounted(os.makedev(7, 3), str(mi)) is True
    assert aq.mounted(os.makedev(7, 4), str(mi)) is False
    assert aq.mounted(os.makedev(7, 3), str(tmp_path / "nope")) is None


def test_cli_acquire_with_case(noindex_dir, capsys):
    src, out, case = noindex_dir / "s.bin", str(noindex_dir / "o.dd"), str(noindex_dir / "c.noindex")
    src.write_bytes(DATA)
    assert main(["acquire", str(src), "--out", out, "--case", case, "--json"]) == 0
    meta = json.loads(capsys.readouterr().out)
    assert meta["digests"]["sha256"] == sha(DATA) and meta["verified"] is True
    assert meta["digest_scope"] == "logical_media"
    assert json.load(open(out + ".json"))["digests"] == meta["digests"]
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert [e["action"] for e in events] == ["acquire_start", "acquire_done"] and events[1]["sha256"] == sha(DATA)
    assert events[1]["details"]["digest_scope"] == "logical_media"
    assert main(["acquire", str(src), "--out", out, "--case", case]) == 1
    events = [json.loads(x)["event"] for x in open(os.path.join(case, "audit.jsonl"))]
    assert events[-1]["action"] == "acquire_failed"


@pytest.mark.integration
@pytest.mark.skipif(not sys.platform.startswith("linux") or os.geteuid() != 0 or not shutil.which("losetup"),
                    reason="needs root and losetup on Linux")
def test_acquire_read_only_loop_device(tmp_path):
    backing = tmp_path / "disk.bin"
    backing.write_bytes(DATA[: 1 << 20])
    try:
        dev = subprocess.run(["losetup", "--find", "--show", "--read-only", str(backing)],
                             capture_output=True, text=True, check=True).stdout.strip()
    except subprocess.CalledProcessError as exc:
        pytest.skip(f"losetup unavailable: {exc.stderr.strip()}")
    try:
        res = aq.acquire(dev, str(tmp_path / "loop.dd"))
        assert res.size == 1 << 20 and res.sector_size in (512, 4096) and res.verified
        assert res.digests.sha256 == sha(DATA[: 1 << 20]) and res.source_mounted is False
    finally:
        subprocess.run(["losetup", "-d", dev], check=False)
    assert sha(backing.read_bytes()) == sha(DATA[: 1 << 20])


def test_macos_device_geometry_comes_from_dkioc_ioctls(monkeypatch):
    """lseek(SEEK_END) on /dev/rdiskN is 0 on macOS: size = DKIOCGETBLOCKCOUNT * DKIOCGETBLOCKSIZE."""
    import fcntl
    import stat as st
    import struct
    import types

    import analizator.acquire as acq

    calls = []

    def ioctl(fd, req, buf):
        calls.append(req)
        return {acq.DKIOCGETBLOCKSIZE: struct.pack("I", 4096),
                acq.DKIOCGETBLOCKCOUNT: struct.pack("Q", 1000)}[req]

    monkeypatch.setattr(acq.sys, "platform", "darwin")
    monkeypatch.setattr(fcntl, "ioctl", ioctl)
    fake_os = types.SimpleNamespace(fstat=lambda fd: types.SimpleNamespace(st_mode=st.S_IFCHR | 0o640),
                                    lseek=lambda fd, off, how: 0, SEEK_END=2)
    monkeypatch.setattr(acq, "os", fake_os)
    assert acq.source_geometry(99) == (4096 * 1000, 4096, True)
    assert calls == [acq.DKIOCGETBLOCKSIZE, acq.DKIOCGETBLOCKCOUNT]


@pytest.mark.parametrize(("verified", "status", "event", "code", "registered"), [
    (True, "verified", "acquire_done", 0, 1),
    (False, "mismatch", "acquire_mismatch", 3, 0),
    (None, "unverified", "acquire_unverified", 0, 0),
])
def test_acquire_case_only_registers_verified_output(
    noindex_dir, capsys, monkeypatch, verified, status, event, code, registered,
):
    import sqlite3

    src, out, case = noindex_dir / "source.raw", noindex_dir / "out.dd", noindex_dir / "case.noindex"
    src.write_bytes(DATA)
    monkeypatch.setattr(aq, "_verify", lambda *args: verified)
    assert main(["acquire", str(src), "--out", str(out), "--case", str(case), "--json"]) == code
    assert out.read_bytes() == DATA
    assert json.loads(capsys.readouterr().out)["verification_status"] == status
    events = [json.loads(row)["event"] for row in (case / "audit.jsonl").read_text().splitlines()]
    assert events[-1]["action"] == event and events[-1]["details"]["verification_status"] == status
    with sqlite3.connect(case / "case.db") as db:
        assert db.execute("SELECT COUNT(*) FROM evidence").fetchone()[0] == registered
