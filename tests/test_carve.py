# FILE: tests/test_carve.py
import hashlib
import importlib.util
import io
import json
import os
import shutil
import struct
import subprocess
import zipfile
import zlib

import pytest

from analizator import carve
from analizator.carve import carve_messages, carve_range, header_regex
from analizator.fs.tsk_alloc import complement, merge, unallocated_ranges


def png() -> bytes:
    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))
    return b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 1, 1, 8, 0, 0, 0, 0)) + \
        chunk(b"IDAT", zlib.compress(b"\x00\x00")) + chunk(b"IEND", b"")


def zipdata() -> bytes:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as z:
        z.writestr("a.txt", "hello" * 100)
    return buf.getvalue()


JPEG = b"\xff\xd8\xff\xe0" + b"JFIF" + os.urandom(3000).replace(b"\xff\xd9", b"\x00\x00") + b"\xff\xd9"
GIF = b"GIF89a" + b"\x01\x00" * 20 + b"\x00\x3b"
PDF = b"%PDF-1.7\n1 0 obj\n<<>>\nendobj\n%%EOF"


def reader(buf):
    return lambda off, n: buf[off:off + n]


def test_carve_all_types_and_skip_false_headers():
    parts = [b"\x00" * 100, JPEG, b"junk\xff\xd8\xff\xe1 no footer here", b"\x00" * 50, png(), GIF, PDF,
             b"\x89PNG\r\n\x1a\n\x00\x00\x00\x05!!!!", zipdata(), b"\x00" * 10]
    buf = b"".join(parts)
    hits = list(carve_range(reader(buf), 0, len(buf), list(carve.TYPES)))
    kinds = [(k, buf[o:o + n]) for k, o, n in hits]
    assert [k for k, _ in kinds] == ["jpeg", "png", "gif", "pdf", "zip"]
    assert kinds[0][1] == JPEG and kinds[1][1] == png() and kinds[2][1] == GIF and kinds[3][1] == PDF
    assert zipfile.ZipFile(io.BytesIO(kinds[4][1])).read("a.txt") == b"hello" * 100


def test_range_bounds_window_split_and_types(monkeypatch):
    monkeypatch.setattr(carve, "WINDOW", 64)
    buf = b"\x00" * 60 + png() + b"\x00" * 5
    (hit,) = carve_range(reader(buf), 0, len(buf), ["png"])
    assert hit == ("png", 60, len(png()))
    assert list(carve_range(reader(buf), 0, 60 + len(png()) - 1, ["png"])) == []  # end outside range
    assert list(carve_range(reader(buf), 61, len(buf), ["png"])) == []
    with pytest.raises(ValueError):
        header_regex(["exe"])
    with pytest.raises(ValueError):
        header_regex([])


def test_messages_stream_and_limits(monkeypatch):
    monkeypatch.setattr(carve, "CHUNK", 1000)
    buf = JPEG + GIF
    msgs = list(carve_messages(reader(buf), [(0, len(buf))], ["jpeg", "gif"], []))
    jpeg = [m for m in msgs if m.source_path == "carved/jpeg@0"]
    assert [m.data["offset"] for m in jpeg] == [0, 1000, 2000, 3000, len(JPEG)] and jpeg[-1].data["last"]
    assert msgs[-1].source_path == f"carved/gif@{len(JPEG)}"
    monkeypatch.setattr(carve, "MAX_HITS", 1)
    errors: list[str] = []
    assert {m.data["seq"] for m in carve_messages(reader(buf), [(0, len(buf))], ["jpeg", "gif"], errors)} == {1}
    assert "limit" in errors[0]


@pytest.mark.skipif(carve._carve_start is None, reason="requires native core 0.8")
def test_native_headers_and_window_parity(monkeypatch):
    from itertools import combinations

    start = carve._carve_start
    assert start(b"xyz", b"") == start(b"xyz", b"ab") == start(b"xyz", b"abcade") == 0
    monkeypatch.setattr(carve, "WINDOW", 8192)
    samples = dict(jpeg=JPEG, png=png(), gif=GIF, pdf=PDF, zip=zipdata())
    for kind, body in samples.items():
        assert start(bytes(5000) + body, carve._PREFIXES[kind][:3]) == 5000
    for width in range(2, 6):
        for selected in combinations(samples, width):
            types = list(reversed(selected))
            buf = bytes(8190) + b"".join(samples.values()) + bytes(5000) + b"%PDx" + PDF + GIF[:-1]
            with monkeypatch.context() as ref:
                ref.setattr(carve, "_carve_start", None)
                expected = list(carve_range(reader(buf), 0, len(buf), types))
            assert list(carve_range(reader(buf), 0, len(buf), types)) == expected


def test_interval_helpers():
    assert merge([(5, 7), (0, 2), (1, 3), (7, 9)]) == [(0, 3), (5, 9)]
    assert complement([(2, 4), (3, 6), (8, 10)], 12) == [(0, 2), (6, 8), (10, 12)]
    assert complement([], 3) == [(0, 3)] and complement([(0, 3)], 3) == []


@pytest.mark.integration
@pytest.mark.skipif(importlib.util.find_spec("pytsk3") is None, reason="pytsk3 not installed")
def test_carve_cli_unallocated_vs_all(tmp_path, capsys):
    if not all(shutil.which(t) for t in ("mkfs.vfat", "mcopy", "mdel")):
        pytest.skip("mtools/dosfstools missing")
    from analizator.casedb import CaseDB
    from analizator.cli import main

    img = str(tmp_path / "fat.img")
    with open(img, "wb") as fh:
        fh.truncate(8 << 20)
    subprocess.run(["mkfs.vfat", img], check=True, capture_output=True)
    (tmp_path / "gone.bin").write_bytes(b"\x00" * 7 + png() + b"\x00" * 3)
    (tmp_path / "live.pdf").write_bytes(PDF)
    for name in ("gone.bin", "live.pdf"):
        subprocess.run(["mcopy", "-i", img, str(tmp_path / name), f"::/{name}"], check=True)
    subprocess.run(["mdel", "-i", img, "::/gone.bin"], check=True)
    before = hashlib.sha256(open(img, "rb").read()).hexdigest()
    case = str(tmp_path / "case.noindex")
    assert main(["carve", img, "--case", case, "--json"]) == 0
    out = json.loads(capsys.readouterr().out)
    (rec,) = out["files"]
    assert rec["path"].startswith("carved/png@") and rec["sha256"] == hashlib.sha256(png()).hexdigest()
    assert open(os.path.join(case, out["out"], rec["file"]), "rb").read() == png()
    assert main(["carve", img, "--case", case, "--all", "--types", "png,pdf", "--json"]) == 0
    out2 = json.loads(capsys.readouterr().out)
    assert sorted(r["path"].split("@")[0] for r in out2["files"]) == ["carved/pdf", "carved/png"]
    arts = CaseDB(os.path.join(case, "case.db")).artifacts("carved_file")
    assert len(arts) == 3 and arts[0]["data"]["image_offset"] == arts[0]["data"]["partition_offset"]
    assert main(["carve", img, "--case", case, "--types", "exe"]) == 1
    assert hashlib.sha256(open(img, "rb").read()).hexdigest() == before


@pytest.mark.parametrize("types", [["pdf", "gif"], ["gif", "pdf"], ["pdf"]])
def test_header_selection_across_windows(monkeypatch, types):
    monkeypatch.setattr(carve, "WINDOW", 64)
    buf = b"PK\x03\x04" + bytes(58) + PDF + GIF + b"%PDF-1.9"
    expected = [("pdf", 62, len(PDF))]
    if "gif" in types:
        expected.append(("gif", 62 + len(PDF), len(GIF)))
    assert list(carve_range(reader(buf), 0, len(buf), types)) == expected


def _volume(data, count, used=()):
    from types import SimpleNamespace as NS

    def open_meta(inode):
        if inode == 6:
            return NS(read_random=lambda off, n: data[off:off + n])
        return [[NS(addr=a, len=b-a, flags=0) for a, b in used]]

    info = NS(block_size=512, block_count=count)
    entry = NS(allocated=True, inode=24, kind="file", path="/live")
    return NS(fs_type="ntfs", _fs=NS(info=info, open_meta=open_meta), walk=lambda: [entry], errors=[])


def test_ntfs_free_requires_bitmap_and_file_agreement():
    fs = _volume(b"\x82\x01", 11, [(4, 6)])
    assert unallocated_ranges(fs) == [(0, 512), (1024, 2048), (3072, 3584), (4608, 5632)]


def test_ntfs_truncated_bitmap_stops_carving():
    with pytest.raises(ValueError, match="Bitmap"):
        unallocated_ranges(_volume(bytes(1), 9))


def test_unreadable_file_runs_stop_carving():
    fs = _volume(bytes(2), 16)

    def fail(inode):
        raise OSError("missing metadata")

    fs._fs.open_meta = fail
    with pytest.raises((ValueError, OSError)):
        unallocated_ranges(fs)


@pytest.mark.parametrize("name", ["ntfs.raw.gz", "ntfs_idx.raw.gz"])
def test_ntfs_free_matches_volume_bitmap(name):
    import gzip
    from pathlib import Path
    from types import SimpleNamespace

    pytest.importorskip("pytsk3")
    from analizator.contracts.types import Partition
    from analizator.fs.tsk import TskFileSystem

    data = gzip.decompress((Path(__file__).parent / "data" / name).read_bytes())
    image = SimpleNamespace(read_at=lambda off, n: data[off:off + n], info=lambda: SimpleNamespace(size=len(data)))
    fs = TskFileSystem(image, Partition(0, 0, len(data), "none", ""))
    count, size = fs._fs.info.block_count, fs._fs.info.block_size
    bitmap = fs._fs.open_meta(inode=6).read_random(0, (count + 7) // 8)
    expected = [i for i in range(count) if not bitmap[i // 8] & (1 << (i % 8))]
    assert [i for a, b in unallocated_ranges(fs) for i in range(a // size, b // size)] == expected


def test_bitmap_windows_and_padding():
    count = 65536 * 8 + 3
    fs = _volume(b"\xff" * 65535 + b"\x7f\x04", count)
    assert unallocated_ranges(fs) == [((count - 4) * 512, (count - 1) * 512)]
    assert unallocated_ranges(_volume(bytes(2), 9)) == [(0, 9 * 512)]
    assert unallocated_ranges(_volume(b"\xff\xff", 9)) == []


def test_incomplete_walk_and_invalid_partition_stop_carving():
    fs = _volume(bytes(2), 16)
    with pytest.raises(ValueError, match="size"):
        unallocated_ranges(fs, limit=8191)
    fs.errors.append("cannot open directory")
    with pytest.raises(ValueError, match="incomplete"):
        unallocated_ranges(fs)


def test_ntfs_fragment_limit(monkeypatch):
    monkeypatch.setattr("analizator.fs.tsk_alloc.MAX_RUNS", 2)
    with pytest.raises(ValueError, match="too many"):
        unallocated_ranges(_volume(b"\x55", 8))
