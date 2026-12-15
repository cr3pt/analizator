import base64
import io
import json
import shutil
import subprocess
import sys

import pytest

from analizator.contracts.types import Artifact, FileEntry
from analizator.preview import blocks as B
from analizator.preview import run as prun
from analizator.preview import text as ptext
from analizator.preview.plugin import Options
from analizator.preview.validate import Collector, PreviewInvalid, check_block, clean


class MemSource:
    def __init__(self, data, name="f"):
        self.data, self.name, self.size = data, name, len(data)

    def read(self, offset, length):
        return self.data[offset:offset + length]


def preview(data, name="f", plugin="auto"):
    col = Collector()
    prun.emit(prun.render(MemSource(data, name), plugin, Options()), "/" + name, col.add)
    return col.result()


def kinds(p):
    return [b["type"] for b in p.blocks]


def test_text_encodings_detected():
    assert ptext.detect("zażółć".encode())[0] == "utf-8"
    assert ptext.detect("zażółć".encode("utf-16"))[0] == "utf-16"
    assert ptext.detect("abc def ghi jkl".encode("utf-16-le")) == ("utf-16-le", True)
    assert ptext.detect("zażółć gęślą jaźń".encode("cp1250")) == ("cp1250", True)
    assert ptext.detect(b"caf\xe9 cr\xe8me") == ("cp1252", True)
    assert ptext.detect("ż".encode() * 3 + "ż".encode()[:1])[0] == "utf-8"  # cut by the size limit


def test_text_preview_blocks_and_bidi_finding():
    p = preview("admin‮)txt.exe\nline2\r\n".encode(), "a.txt")
    assert p.plugin == "text" and "text" in p.choices
    assert kinds(p) == ["properties", "findings", "text"]
    body = p.blocks[2]["text"]
    assert "‮" not in body and "\\u202e" in body and "\r" not in body
    assert p.blocks[1]["items"][0]["kind"] == "bidi_control"


def test_binary_gets_no_plugin():
    p = preview(bytes(range(256)) * 4, "x.bin")
    assert p.plugin == "" and kinds(p) == ["error"]


def test_clean_neutralises_controls():
    assert clean("a\x1b[31mb\tc") == "a\\u001b[31mb\\u0009c"
    assert clean("a\tb\x07\nc", multiline=True) == "a\tb\\u0007\nc"


def part(i, seq, last, raw):
    return Artifact("preview", "block_part", "/f", None,
                    {"block": i, "seq": seq, "last": last, "b64": base64.b64encode(raw).decode()})


def test_collector_rejects_hostile_input():
    for bad in ([part(1, 0, True, b"{}")], [part(0, 1, True, b"{}")],
                [part(0, 0, False, b"{}"), part(1, 0, True, b"{}")]):
        col = Collector()
        with pytest.raises(PreviewInvalid):
            for a in bad:
                col.add(a)
            col.result()
    for raw in (b'{"type":"error","message":"a","message":"b"}', b'{"type":"error","message":"a","x":1}',
                b'{"type":"nav","page":3,"pages":2,"label":"p"}', b'{"type":"text","title":"t","text":"x",'
                b'"encoding":"u","truncated":1}', b'[1]', b'{"type":"table","title":"t","columns":[],'
                b'"rows":[[NaN]],"truncated":false}'):
        col = Collector()
        col.add(part(0, 0, True, raw))
        with pytest.raises(PreviewInvalid):
            col.result()


def test_image_block_pixel_count_checked():
    good = B.image("i", 2, 1, bytes(8))
    assert check_block(good)["rgba"] == bytes(8)
    with pytest.raises(PreviewInvalid):
        check_block({**good, "rgba": base64.b64encode(bytes(7)).decode()})
    with pytest.raises(PreviewInvalid):
        check_block({**good, "width": B.MAX_SIDE + 1})


def test_parts_split_large_blocks():
    body = "x" * 1_900_000
    got = []
    prun.emit([{"type": "plugin", "name": "text", "choices": []}, B.text("t", body)], "/f", got.append)
    lasts = [a.data["last"] for a in got]
    assert lasts[0] and lasts[-1] and not any(lasts[1:-1]) and len(got) > 3
    assert all(len(a.data["b64"]) < 1 << 20 for a in got)  # IPC limit for artifact data
    col = Collector()
    for a in got:
        col.add(a)
    assert col.result().blocks[0]["text"] == body


PIL = pytest.importorskip("PIL.Image")


def png(w=40, h=20, trailing=b"", exif=None):
    img = PIL.new("RGB", (w, h), (255, 0, 0))
    buf = io.BytesIO()
    img.save(buf, "PNG", exif=exif) if exif is not None else img.save(buf, "PNG")
    return buf.getvalue() + trailing


def test_image_preview_pixels_props_and_appended_data():
    p = preview(png(trailing=b"PK\x03\x04hidden"), "a.png")
    assert p.plugin == "image" and kinds(p) == ["properties", "findings", "image"]
    img = p.blocks[2]
    assert (img["width"], img["height"]) == (40, 20) and img["rgba"][:4] == b"\xff\x00\x00\xff"
    assert dict(map(tuple, p.blocks[0]["items"]))["format"] == "PNG"
    assert p.blocks[1]["items"][0]["kind"] == "appended_data"


def test_image_is_shrunk_and_exif_gps_decoded():
    from PIL import ExifTags, Image

    exif = Image.Exif()
    exif[ExifTags.Base.Make] = "Apple\x1b[2J"
    exif.get_ifd(ExifTags.IFD.GPSInfo).update({2: (52.0, 13.0, 30.0), 1: "N"})
    p = preview(png(4000, 100, exif=exif), "big.png")
    props = dict(map(tuple, p.blocks[0]["items"]))
    assert props["EXIF Make"] == "Apple\\u001b[2J" and props["GPS GPSLatitude"] == "52.225000"
    assert p.blocks[-1]["width"] == 1600


def test_image_bomb_and_garbage_are_errors_not_crashes():
    import struct
    import zlib

    def chunk(t, d):
        return struct.pack(">I", len(d)) + t + d + struct.pack(">I", zlib.crc32(t + d))

    bomb = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 30000, 30000, 8, 2, 0, 0, 0)) + \
        chunk(b"IEND", b"")
    for data in (bomb, b"\x89PNG\r\n\x1a\n" + b"\xff" * 100):
        p = preview(data, "x.png")
        assert kinds(p)[-1] == "error"


def test_eps_is_never_handed_to_pillow():
    p = preview(b"%!PS-Adobe-3.0 EPSF-3.0\n%%BoundingBox: 0 0 10 10\n", "x.eps", plugin="image")
    assert kinds(p) == ["error"]


def test_parent_side_never_imports_decoders():
    code = ("import sys, analizator.fsbackend, analizator.preview.validate;"
            "bad = [m for m in ('PIL', 'pillow_heif', 'analizator.preview.image') if m in sys.modules];"
            "sys.exit(1 if bad else 0)")
    assert subprocess.run([sys.executable, "-c", code]).returncode == 0


class FakeFs:
    fs_type = "fake"

    def __init__(self, files):
        self.files = files

    def stat(self, path):
        return FileEntry(path, 1, "file" if path in self.files else "dir", len(self.files.get(path, b"")), True)

    def read(self, path, offset, size):
        return self.files[path][offset:offset + size]


def test_in_process_backend_and_task_params():
    from analizator.fsbackend import InProcessFs
    from analizator.worker.tasks.fs import TaskParamsError, validate

    fs = InProcessFs(FakeFs({"/a.txt": b"hello"}))
    assert fs.preview("/a.txt").blocks[-1]["text"] == "hello"
    with pytest.raises(ValueError):
        fs.preview("/dir")
    assert validate({"op": "preview", "size": 1, "plugin": "image"})["plugin"] == "image"
    assert validate({"op": "preview", "size": 1, "query": "SELECT 1", "offset": 1000})["query"] == "SELECT 1"
    for bad in ({"plugin": "../x"}, {"page": -1}, {"page": True}, {"query": 1}, {"query": "x" * 8001},
                {"query": "SELECT '\x00'"}, {"offset": -1}):
        with pytest.raises(TaskParamsError):
            validate({"op": "preview", "size": 1, **bad})


@pytest.mark.integration
@pytest.mark.skipif(shutil.which("mke2fs") is None, reason="e2fsprogs not installed")
def test_preview_in_sandboxed_worker(tmp_path):
    pytest.importorskip("pytsk3")
    from analizator.contracts.types import Partition
    from analizator.fsbackend import EvidenceError, WorkerFs
    from analizator.isolated import open_evidence

    tree = tmp_path / "tree"
    tree.mkdir()
    (tree / "p.png").write_bytes(png(trailing=b"x" * 10))
    (tree / "n.txt").write_text("notatka: zażółć\n")
    from tests.test_preview_pdf import text_pdf

    (tree / "d.pdf").write_bytes(text_pdf())
    from tests.test_preview_sqlite import make_db

    (tmp_path / "dbsrc").mkdir()
    db, wal = make_db(tmp_path / "dbsrc", wal_rows=("z WAL",))
    (tree / "m.db").write_bytes(db)
    (tree / "m.db-wal").write_bytes(wal)
    import gzip
    from pathlib import Path

    pst = Path(__file__).parent / "data" / "javalibpst" / "dist-list.pst.gz"
    (tree / "o.pst").write_bytes(gzip.decompress(pst.read_bytes()))
    ese_gz = Path(__file__).parent / "data" / "ese" / "Catalog1.edb.gz"
    (tree / "Catalog1.edb").write_bytes(gzip.decompress(ese_gz.read_bytes()))
    img = tmp_path / "fs.img"
    subprocess.run(["mke2fs", "-q", "-t", "ext4", "-F", "-d", str(tree), str(img), "16M"],
                   check=True, capture_output=True)
    ev = open_evidence(str(img))
    fs = WorkerFs(ev, Partition(0, 0, ev.info().size, "none", ""))
    p = fs.preview("/p.png")
    assert p.plugin == "image" and p.blocks[-1]["rgba"][:4] == b"\xff\x00\x00\xff"
    t = fs.preview("/n.txt", plugin="text")
    assert t.blocks[-1]["text"] == "notatka: zażółć\n"
    assert json.dumps(t.blocks[0])  # plain JSON, no bytes outside image blocks
    d = fs.preview("/d.pdf")
    assert d.plugin == "pdf" and "image" in [b["type"] for b in d.blocks] or "pypdfium2" not in str(d.blocks)
    assert any("Hello PDF" in b.get("text", "") for b in d.blocks) or pytest.importorskip("pypdfium2") is None
    m = fs.preview("/m.db", page=1)
    rows = [b for b in m.blocks if b.get("title", "").startswith("Table:")][0]["rows"]
    assert [r[2] for r in rows] == ["cześć\\u202e", "z WAL"]
    q = fs.preview("/m.db", page=1, offset=1, query='SELECT body FROM "msg ""x""" ORDER BY id')
    assert [b for b in q.blocks if b.get("title") == "Query result"][0]["rows"] == [["z WAL"]]
    import importlib.util

    if importlib.util.find_spec("pypff"):
        o = fs.preview("/o.pst")  # libpff (native) under Landlock + seccomp
        assert o.plugin == "pst" and any(b.get("title") == "Messages" for b in o.blocks)
    c = fs.preview("/Catalog1.edb", query="SELECT count(*) FROM namespace")
    assert c.plugin == "ese" and [b for b in c.blocks if b.get("title") == "Query result"][0]["rows"] == [[1373]]
    with pytest.raises(EvidenceError):
        fs.preview("/")


def test_missing_decoder_is_a_clear_error(monkeypatch):
    import builtins

    real = builtins.__import__

    def no_pil(name, *a, **k):
        if name == "PIL" or name.startswith("PIL."):
            raise ModuleNotFoundError(f"No module named {name!r}", name="PIL")
        return real(name, *a, **k)

    monkeypatch.setattr(builtins, "__import__", no_pil)
    p = preview(b"\x89PNG\r\n\x1a\n" + bytes(64), "a.png")
    msg = p.blocks[-1]["message"]
    assert p.blocks[-1]["type"] == "error" and "needs the Python module PIL" in msg and "reinstall" in msg


def test_preview_decoders_are_core_dependencies():
    import tomllib
    from pathlib import Path

    meta = tomllib.loads((Path(__file__).parents[1] / "pyproject.toml").read_text())["project"]
    core = " ".join(meta["dependencies"])
    for dist in ("Pillow", "pillow-heif", "pypdfium2", "olefile", "xlrd", "libpff-python"):
        assert dist in core, dist
