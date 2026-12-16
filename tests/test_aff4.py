# FILE: tests/test_aff4.py
"""AFF4 (T-067): Turtle subset, Snappy/LZ4 decoders, image streams in bevies, maps with gaps and
symbolic targets, striped sets, sniffing and the worker path (hash, ls); hostile containers; the
AFF4 Standard reference images (Evimetry) when ANALIZATOR_AFF4_IMAGES is set."""
import gzip
import hashlib
import io
import os
import random
import zipfile
from pathlib import Path

import pytest

from analizator.cli import main
from analizator.imageio import sniff
from analizator.imageio.aff4 import Aff4Error, Aff4Image, segment_names
from analizator.imageio.aff4_codec import CodecError, lz4_block, snappy
from analizator.imageio.aff4_turtle import Literal, TurtleError, parse
from tests.aff4_build import build, snappy_encode

DATA = Path(__file__).parent / "data"
REAL = os.environ.get("ANALIZATOR_AFF4_IMAGES", "")
DISK_MD5 = "dd6dbda282e27fd0d196abd95f5c3e58"  # Base-Linear: same disk in the linear, all-hashes and striped images
PDF_SHA1 = "5a2fee16139c7b017b7f1961d842d355a860c7ac"  # pyaff4 reference_test: file at 0x10000 + 0xfc3000


class Blob:
    def __init__(self, b: bytes) -> None:
        self.b, self.size = b, len(b)

    def pread(self, n: int, off: int) -> bytes:
        return self.b[off:off + n]


def test_turtle_subset() -> None:
    g = parse(b'@prefix a4: <http://aff4.org/Schema#> .\n@prefix : <aff4://v> .\n'
              b'<aff4://x> a a4:Map , a4:Image ; a4:size "12"^^<http://www.w3.org/2001/XMLSchema#long> ;\n'
              b'  a4:notes """multi\nline "q" """ , "esc \\"x\\"\\u0041"@en ; a4:stored : .\n# comment\n')
    x = g["aff4://x"]
    assert x["http://www.w3.org/1999/02/22-rdf-syntax-ns#type"] == ["http://aff4.org/Schema#Map",
                                                                     "http://aff4.org/Schema#Image"]
    assert x["http://aff4.org/Schema#size"][0] == Literal("12", "http://www.w3.org/2001/XMLSchema#long")
    assert [o.value for o in x["http://aff4.org/Schema#notes"]] == ['multi\nline "q" ', 'esc "x"A']
    assert x["http://aff4.org/Schema#stored"] == ["aff4://v"]
    for bad in (b"<a> <b> ", b"x:y <b> <c> .", b"<a> <b> {} .", b"\xff\xfe"):
        with pytest.raises(TurtleError):
            parse(bad)


def test_codecs() -> None:
    rnd = random.Random(67)
    for _ in range(50):
        data = bytes(rnd.choice(b"ab\0") for _ in range(rnd.randrange(1, 5000))) + rnd.randbytes(rnd.randrange(50))
        assert snappy(snappy_encode(data), 1 << 20) == data
    with pytest.raises(CodecError):
        snappy(b"\x10" + b"\x0a" + b"\x00\x10", 1 << 20)  # copy before any output
    with pytest.raises(CodecError):
        snappy(snappy_encode(b"x" * 100), 50)  # larger than the chunk
    with pytest.raises(CodecError):
        lz4_block(b"\x1f\x41\x05\x00", 1 << 20)  # match offset past the output
    for _ in range(300):
        junk = rnd.randbytes(rnd.randrange(1, 64))
        for fn in (snappy, lz4_block):
            try:
                assert len(fn(junk, 4096)) <= 4096
            except CodecError:
                pass


@pytest.mark.parametrize("method", ["snappy", "lz4", "deflate", "stored"])
def test_stream_map_and_symbolic(method: str) -> None:
    if method == "lz4":
        pytest.importorskip("lz4")
    rnd = random.Random(1)
    stream = rnd.randbytes(3000) + b"abcd" * 3000 + rnd.randbytes(1234)  # 5 chunks of 4 KiB in 3 bevies
    ranges = [(0, 8192, 100, 0), (20000, 1000, 0, 2), (30000, 600, 0, 3), (40000, 4000, 12000, 0)]
    targets = ["aff4://s1", "http://aff4.org/Schema#Zero", "http://aff4.org/Schema#SymbolicStreamFF",
               "http://aff4.org/Schema#UnreadableData"]
    img = Aff4Image([Blob(build(stream, ranges, targets, 50000, method))])
    assert img.info().size == 50000 and img.info().sector_size == 512
    want = bytearray(50000)
    want[0:8192] = stream[100:8292]
    want[20000:21000] = b"\xff" * 1000
    want[30000:30600] = (b"UNREADABLEDATA" * 50)[:600]
    want[40000:44000] = stream[12000:16000]
    assert img.read_at(0, 50000) == bytes(want)
    assert img.read_at(8000, 500) == bytes(want[8000:8500]) and img.read_at(49990, 100) == bytes(10)
    assert img.metadata()["caseNumber"] == 'K-1 "x"'


def test_striped_set(tmp_path: Path) -> None:
    stream = random.Random(2).randbytes(9000)
    turtle_other = '<aff4://s2> a <http://aff4.org/Schema#ImageStream> .\n'
    a = build(stream, [(0, 9000, 0, 0), (9000, 4000, 0, 1)], ["aff4://s1", "aff4://s9"], 13000, volume="aff4://v1",
              extra=turtle_other)
    second = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(build(stream[:4000], [], [], 1, volume="aff4://v2")), "r") as src, \
            zipfile.ZipFile(second, "w") as dst:  # the second file holds stream s9
        for info in src.infolist():
            data = src.read(info)
            name = info.filename.replace("s1", "s9").replace("m1", "m9")
            if info.filename == "information.turtle":
                data = data.replace(b"aff4://s1", b"aff4://s9").replace(b"aff4://m1", b"aff4://m9")
            dst.writestr(name, data)
    (tmp_path / "x_1.aff4").write_bytes(a)
    (tmp_path / "x_2.aff4").write_bytes(second.getvalue())
    names = segment_names(str(tmp_path / "x_2.aff4"))
    assert [Path(n).name for n in names] == ["x_2.aff4", "x_1.aff4"]
    img = Aff4Image([Blob(Path(n).read_bytes()) for n in segment_names(str(tmp_path / "x_1.aff4"))])
    assert img.read_at(0, 13000) == stream + stream[:4000]
    with pytest.raises(Aff4Error, match="not found"):
        Aff4Image([Blob(a)])  # second file missing


def test_hostile_containers() -> None:
    good = build(b"x" * 5000, [(0, 5000, 0, 0)], ["aff4://s1"], 5000)
    for bad in (b"PK\x03\x04" + bytes(100), good[:len(good) // 2]):
        with pytest.raises(Aff4Error):
            Aff4Image([Blob(bad)])
    with pytest.raises(Aff4Error, match="past its idx"):
        Aff4Image([Blob(build(b"x" * 5000, [(0, 5000, 0, 7)], ["aff4://s1"], 5000))])
    loop = build(b"", [(0, 10, 0, 0)], ["aff4://m1"], 10)  # map whose target is itself
    with pytest.raises(Aff4Error, match="deep"):
        Aff4Image([Blob(loop)])
    rnd = random.Random(3)
    for _ in range(150):
        b = bytearray(good)
        for _ in range(6):
            b[rnd.randrange(len(b))] = rnd.randrange(256)
        try:
            Aff4Image([Blob(bytes(b))]).read_at(0, 5000)
        except (Aff4Error, ValueError):
            pass


def test_sniff_and_worker(tmp_path: Path, capsys: pytest.CaptureFixture[str]) -> None:
    disk = gzip.decompress((DATA / "fat12.raw.gz").read_bytes())
    p = tmp_path / "fat.aff4"
    p.write_bytes(build(disk, [(0, len(disk), 0, 0)], ["aff4://s1"], len(disk), chunk=32768, per_bevy=16))
    plainzip = tmp_path / "a.zip"
    with zipfile.ZipFile(plainzip, "w") as z:
        z.writestr("x.txt", "x")
    assert sniff(str(p)) == "aff4" and sniff(str(plainzip)) == "archive"
    capsys.readouterr()
    assert main(["hash", str(p), "--json"]) == 0
    assert hashlib.md5(disk).hexdigest() in capsys.readouterr().out
    assert main(["ls", str(p), "-r"]) == 0
    raw = tmp_path / "fat.raw"
    raw.write_bytes(disk)
    capsys.readouterr()
    main(["ls", str(p), "-r"])
    out_aff4 = capsys.readouterr().out
    main(["ls", str(raw), "-r"])
    assert out_aff4 == capsys.readouterr().out


@pytest.mark.skipif(not REAL, reason="ANALIZATOR_AFF4_IMAGES not set (scripts/fetch_aff4_samples.sh)")
@pytest.mark.parametrize("names", [["Base-Linear.aff4"], ["Base-Linear-AllHashes.aff4"],
                                   ["Base-Linear_1.aff4", "Base-Linear_2.aff4"]])
def test_reference_images(names: list[str], capsys: pytest.CaptureFixture[str]) -> None:
    img = Aff4Image([Blob((Path(REAL) / n).read_bytes()) for n in names])
    pdf = img.read_at(0x10000 + 0xFC3000, 629087)
    assert hashlib.sha1(pdf).hexdigest() == PDF_SHA1
    md5 = hashlib.md5()
    for off in range(0, img.info().size, 1 << 22):
        md5.update(img.read_at(off, 1 << 22))
    assert md5.hexdigest() == DISK_MD5
    for urn, s in img._streams.items():  # every stream matches the MD5 the acquisition tool stored
        if hasattr(s, "chunk"):
            stored = [o.value for o in img.graph[urn].get("http://aff4.org/Schema#hash", [])
                      if o.datatype.endswith("MD5")]
            assert stored == [hashlib.md5(s.read(0, s.size)).hexdigest()]
    capsys.readouterr()
    assert main(["ls", str(Path(REAL) / names[0]), "--partition", "1"]) == 0
    assert "$MFT" in capsys.readouterr().out
