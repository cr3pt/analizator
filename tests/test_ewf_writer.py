# FILE: tests/test_ewf_writer.py
import hashlib
import json
import os
import shutil
import subprocess
import zlib

import pytest

from analizator import acquire as aq
from analizator.cli import main
from analizator.imageio.ewf_writer import EwfMeta, EwfWriter, descriptor, header_text, segment_name

pyewf = pytest.importorskip("pyewf")
DATA = os.urandom(512 * 3000) + bytes(512 * 2000)  # incompressible + compressible chunks


def read_back(path):
    h = pyewf.handle()
    h.open(pyewf.glob(path))
    try:
        return h.read(h.get_media_size()), h.get_hash_values(), h.get_header_values()
    finally:
        h.close()


@pytest.mark.parametrize("n,ext", [(1, "E01"), (99, "E99"), (100, "EAA"), (126, "EBA"), (100 + 26 * 26 * 22 - 1, "ZZZ")])
def test_segment_names(n, ext):
    assert segment_name("/x/img.E01", n) == f"/x/img.{ext}"


def test_descriptor_and_header_sanitised():
    d = descriptor("done", 100, 0, 100)
    assert len(d) == 76 and d[:4] == b"done" and d[72:] == zlib.adler32(d[:72]).to_bytes(4, "little")
    text = header_text(EwfMeta(case_number="a\tb\nc", examiner="ż"))
    lines = text.split(b"\n")
    assert lines[:3] == [b"1", b"main", b"c\tn\ta\te\tt\tav\tov\tm\tu\tp\tr"] and lines[3].split(b"\t")[:4] == [b"a b c", b"", b"", b"?"]


def test_writer_roundtrip_multi_segment_with_errors(tmp_path):
    out = str(tmp_path / "m.E01")
    w = EwfWriter(out, len(DATA), meta=EwfMeta(case_number="C-1", examiner="ex"), segment_size=1 << 20)
    for i in range(0, len(DATA), 10_000):
        w.write(DATA[i : i + 10_000])
    segs = w.finish(hashlib.md5(DATA).hexdigest(), hashlib.sha1(DATA).hexdigest(), [7, 8, 9, 400])
    assert len(segs) >= 2 and all(os.path.getsize(s) < 1 << 20 for s in segs)
    data, hashes, header = read_back(out)
    assert data == DATA and hashes == {"MD5": hashlib.md5(DATA).hexdigest(), "SHA1": hashlib.sha1(DATA).hexdigest()}
    assert header["case_number"] == "C-1" and header["examiner_name"] == "ex"
    if shutil.which("ewfverify"):
        r = subprocess.run(["ewfverify", "-q", out], capture_output=True, text=True)
        assert r.returncode == 0 and "SUCCESS" in r.stdout


def test_acquire_e01_cli_and_unaligned_refused(noindex_dir, capsys):
    src, case = noindex_dir / "s.bin", str(noindex_dir / "c.noindex")
    src.write_bytes(DATA)
    out = str(noindex_dir / "ev.E01")
    assert main(["acquire", str(src), "--out", out, "--format", "e01", "--segment-size", "1",
                 "--case", case, "--case-number", "2026/1", "--json"]) == 0
    info = json.loads(capsys.readouterr().out)
    assert info["verified"] is True and info["format"] == "e01" and len(info["files"]) >= 2
    assert all(oct(os.stat(f).st_mode)[-3:] == ("444" if os.name == "nt" else "400") for f in info["files"])
    assert read_back(out)[2]["case_number"] == "2026/1"
    assert main(["hash", out, "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["sha256"] == hashlib.sha256(DATA).hexdigest()
    odd = noindex_dir / "odd.bin"
    odd.write_bytes(b"x" * 1000)
    with pytest.raises(ValueError, match="multiple of 512"):
        aq.acquire(str(odd), str(noindex_dir / "odd.E01"), fmt="e01")
    with pytest.raises(ValueError, match="must end with .E01"):
        aq.acquire(str(src), str(noindex_dir / "x.e02"), fmt="e01")
    assert not os.path.exists(noindex_dir / "odd.E01")
