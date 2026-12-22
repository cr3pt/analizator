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
from analizator.fs.tsk_alloc import complement, merge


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
