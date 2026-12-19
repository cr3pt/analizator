# FILE: tests/test_acquire_memory.py
"""Live RAM capture (T-072): /proc/iomem parsing, a synthetic /proc/kcore (ELF64 with physical
PT_LOAD addresses and a hole) captured to LiME and read back by the LiME reader; refusals."""
import hashlib
import os
import random
import struct
from pathlib import Path

import pytest

from analizator import acquire_memory as am
from analizator.memory.lime_elf import lime_runs

IOMEM = """00000000-00000fff : Reserved
00001000-00009fff : System RAM
000a0000-000fffff : Reserved
  000a0000-000bffff : PCI Bus 0000:00
00100000-0010ffff : System RAM
  00100000-00100fff : Kernel code
"""


def kcore(path: Path, ram: dict[int, bytes]) -> None:
    """ELF64 core: one PT_LOAD per range, plus a vmalloc-like segment without a physical address."""
    segs = [(0xFFFF888000000000 + p, p, d) for p, d in ram.items()] + [(0xFFFFC90000000000, 2**64 - 1, b"V" * 64)]
    phoff, n = 64, len(segs)
    off = 4096
    ph, body = b"", b""
    for vaddr, paddr, data in segs:
        ph += struct.pack("<IIQQQQQQ", 1, 4, off + len(body), vaddr, paddr, len(data), len(data), 4096)
        body += data
    hdr = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack("<HHIQQQIHHHHHH", 4, 62, 1, 0, phoff, 0, 0, 64, 56, n,
                                                           0, 0, 0)
    path.write_bytes((hdr + ph).ljust(4096, b"\0") + body)


def test_iomem() -> None:
    assert am.system_ram(IOMEM) == [(0x1000, 0x9FFF), (0x100000, 0x10FFFF)]
    with pytest.raises(am.MemoryAcquireError, match="root"):
        am.system_ram("00000000-00000000 : System RAM\n")


def test_capture_to_lime(tmp_path: Path) -> None:
    rnd = random.Random(72)
    low = rnd.randbytes(0x9000)
    high = rnd.randbytes(0x8000)  # only half of the second range is in kcore: the rest is a hole
    kc, io = tmp_path / "kcore", tmp_path / "iomem"
    kcore(kc, {0x1000: low, 0x100000: high})
    io.write_text(IOMEM)
    out = tmp_path / "ram.lime"
    res = am.capture(str(out), kcore=str(kc), iomem=str(io))
    data = out.read_bytes()
    assert res.size == len(data) and res.sha256 == hashlib.sha256(data).hexdigest()
    assert res.unreadable_pages == 8
    assert oct(os.stat(out).st_mode)[-3:] == ("444" if os.name == "nt" else "400")
    runs, info = lime_runs(lambda o, n: data[o:o + n], len(data))
    assert [(r.phys, r.length) for r in runs] == [(0x1000, 0x9000), (0x100000, 0x10000)]
    assert info["trailing_bytes"] == 0
    first, second = runs
    assert data[first.file_offset:first.file_offset + first.length] == low
    assert data[second.file_offset:second.file_offset + second.length] == high + bytes(0x8000)
    with pytest.raises(FileExistsError):
        am.capture(str(out), kcore=str(kc), iomem=str(io))


def test_refusals(tmp_path: Path) -> None:
    assert am.unsupported_reason("linux") is None
    assert "Apple Silicon" in (am.unsupported_reason("darwin") or "")
    assert "driver" in (am.unsupported_reason("win32") or "")
    bad = tmp_path / "kcore"
    bad.write_bytes(b"not elf" * 100)
    io = tmp_path / "iomem"
    io.write_text(IOMEM)
    with pytest.raises(am.MemoryAcquireError, match="ELF64"):
        am.capture(str(tmp_path / "o.lime"), kcore=str(bad), iomem=str(io))
    assert (tmp_path / "o.lime.incomplete").exists() and not (tmp_path / "o.lime").exists()


def test_cli_refuses_without_kcore(noindex_dir: Path, capsys: pytest.CaptureFixture[str]) -> None:
    from analizator.cli import main

    if os.path.exists("/proc/kcore") and os.access("/proc/kcore", os.R_OK):
        pytest.skip("this host exposes /proc/kcore: not capturing the test machine's RAM")
    assert main(["acquire-memory", "--out", str(noindex_dir / "r.lime")]) != 0
    assert not (noindex_dir / "r.lime").exists()


def test_skip_only_gap_and_retry_page(tmp_path, monkeypatch):
    kc, io = tmp_path / "kcore", tmp_path / "iomem"
    kcore(kc, {0: b"A" * 4096, 8192: b"B" * 4096 + b"C" * 4096 + b"D" * 4096})
    io.write_text("00000000-00004fff : System RAM\n")
    output = tmp_path / "ram.lime"
    real = os.pread

    def fail_one(fd, count, off):
        if off and off <= 12288 < off + count:
            raise OSError("bad page")
        return real(fd, count, off)

    monkeypatch.setattr(os, "pread", fail_one)
    res = am.capture(str(output), str(kc), str(io))
    assert res.verified and res.read_finished_utc
    assert res.unreadable_ranges == [(4096, 8191), (12288, 16383)]
    assert output.read_bytes()[32:] == b"A"*4096 + bytes(4096) + b"B"*4096 + bytes(4096) + b"D"*4096
