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


@pytest.mark.parametrize(("fmt", "max_logged"), [("raw", 2), ("raw", 10_000), ("e01", 10_000)])
def test_cli_read_status_preserves_only_documented_ranges(noindex_dir, capsys, monkeypatch, fmt, max_logged):
    if fmt == "e01":
        pytest.importorskip("pyewf")
    src = noindex_dir / "source.bin"
    out = noindex_dir / ("output.E01" if fmt == "e01" else "output.dd")
    case = noindex_dir / "case.noindex"
    # RAW exercises a partial final sector; E01 needs full sectors.
    data = b"x" * (5 * 512 if fmt == "e01" else 4 * 512 + 17)
    src.write_bytes(data)
    original_read = aq._read_chunk

    def simulate_source_read(_read, off, count, sector, result):
        return original_read(faulty(data, {1, 2, 4}), off, count, sector, result)

    monkeypatch.setattr(aq, "_read_chunk", simulate_source_read)
    monkeypatch.setattr(aq, "MAX_BAD_LOGGED", max_logged)
    assert main(["acquire", str(src), "--out", str(out), "--format", fmt, "--case", str(case), "--json"]) == 0
    sidecar = json.loads(capsys.readouterr().out)
    truncated = max_logged < 3
    expected_ranges = [[1, 2]] if truncated else [[1, 2], [4, 1]]
    assert sidecar["verified"] is True
    assert sidecar["digests"]["sha256"] == sha(b"x" * 512 + bytes(1024) + b"x" * 512 + bytes(len(data) - 2048))
    assert sidecar["read_status"] == "zero_filled_at_acquisition"
    assert sidecar["zero_filled_ranges"] == expected_ranges
    assert sidecar["ranges_complete"] is not truncated
    assert json.loads(out.with_suffix(out.suffix + ".json").read_text()) == sidecar

    # Read a saved case even when the evidence is offline.
    out.rename(out.with_suffix(out.suffix + ".offline"))
    assert main(["evidence-status", "--case", str(case), "--check-paths", "--json"]) == 0
    row, = json.loads(capsys.readouterr().out)["evidence"]
    assert row["verification"] == "verified_at_acquisition"
    assert row["availability"] == "unavailable"
    assert row["bad_sectors"] == 3 and row["sector_size"] == 512
    assert row["read_status"] == "zero_filled_at_acquisition"
    assert row["zero_filled_ranges"] == expected_ranges
    assert row["ranges_complete"] is not truncated
    assert main(["evidence-status", "--case", str(case)]) == 0
    assert "zero_filled_at_acquisition" in capsys.readouterr().out


@pytest.mark.parametrize("fmt", ["raw", "e01"])
def test_interrupted_retry_preserves_fragments_and_reopens_case(noindex_dir, monkeypatch, capsys, fmt):
    import random

    if fmt == "e01":
        pytest.importorskip("pyewf")
    from analizator.audit import verify

    source = noindex_dir / "source.raw"
    output = noindex_dir / ("capture.E01" if fmt == "e01" else "capture.dd")
    case = noindex_dir / "case.noindex"
    args = ["acquire", str(source), "--out", str(output), "--format", fmt, "--segment-size", "1",
            "--case", str(case), "--json"]
    read_case = ["evidence-status", "--case", str(case), "--check-paths", "--json"]
    actual_copy = aq.copy

    def stop_after_prefix(count):
        if count >= 1536 << 10:
            raise KeyboardInterrupt

    def interrupt(read, size, sector, sink, res, chunk, progress):
        return actual_copy(read, size, sector, sink, res, 64 << 10, stop_after_prefix)

    with monkeypatch.context() as patch:
        patch.setattr(aq, "copy", interrupt)
        for attempt in range(2):
            source.write_bytes(random.Random(attempt).randbytes(2 << 20))
            with pytest.raises(KeyboardInterrupt):
                main(args)
            assert not output.exists() and not output.with_suffix(output.suffix + ".json").exists()
            assert main(read_case) == 0
            status = json.loads(capsys.readouterr().out)
            assert status["evidence"] == [] and status["audit"]["ok"]
            if not attempt:
                originals = {p: p.read_bytes() for p in noindex_dir.glob("capture*.incomplete")}
                assert len(originals) == (2 if fmt == "e01" else 1)
                assert all(originals.values())
            else:
                assert all(p.read_bytes() == data for p, data in originals.items())
                assert all(p.with_suffix(".1.incomplete").exists() for p in originals)

    # Reading an existing case does not change it; retrying the acquisition can still finish.
    audit = case / "audit.jsonl"
    assert [json.loads(line)["event"]["action"] for line in audit.read_text().splitlines()] == [
        "acquire_start", "acquire_interrupted", "acquire_start", "acquire_interrupted",
    ]
    assert main(args) == 0
    assert json.loads(capsys.readouterr().out)["verified"] is True
    assert main(read_case) == 0
    row, = json.loads(capsys.readouterr().out)["evidence"]
    assert row["verification"] == "verified_at_acquisition" and row["sha256"] == sha(source.read_bytes())
    assert verify(str(audit)).ok


def test_reopen_after_interrupt_before_completion_event(noindex_dir, monkeypatch, capsys):
    from analizator.audit import AuditLog

    source = noindex_dir / "source.bin"
    output = noindex_dir / "verified-but-not-recorded.dd"
    case = noindex_dir / "case.noindex"
    source.write_bytes(DATA)
    append = AuditLog.append

    def interrupt(log, examiner, action, target, **kw):
        if action == "acquire_done":
            raise KeyboardInterrupt
        return append(log, examiner, action, target, **kw)

    with monkeypatch.context() as patch:
        patch.setattr(AuditLog, "append", interrupt)
        with pytest.raises(KeyboardInterrupt):
            main(["acquire", str(source), "--out", str(output), "--case", str(case)])
    assert output.read_bytes() == DATA
    assert main(["evidence-status", "--case", str(case), "--json"]) == 0
    inventory = json.loads(capsys.readouterr().out)
    row, = inventory["evidence"]
    assert inventory["audit"]["ok"] and inventory["audit"]["entries"] == 1
    assert row["sha256"] == sha(DATA) and row["path"] == str(output)
    assert row["verification"] == "not_verified" and row["audit_line"] is None
