import zlib

import pytest

from analizator.preview import pdf_lex
from analizator.preview.pdf_struct import parse
from tests.test_preview import kinds, preview


def obj(n, body, stream=None):
    if stream is None:
        return b"%d 0 obj\n%s\nendobj\n" % (n, body)
    return b"%d 0 obj\n%s\nstream\n%s\nendstream\nendobj\n" % (n, body, stream)


def build(*objs, trailer=b"trailer\n<< /Root 1 0 R >>\n%%EOF\n", head=b"%PDF-1.7\n"):
    return head + b"".join(objs) + trailer


def evil_pdf():
    js = zlib.compress(b"app.alert('x'); this.exportDataObject({cName:'a.exe', nLaunch:2});")
    inner = b"10 0 << /S /URI /URI (http://evil.example/\\(p\\)) >>"
    objstm = zlib.compress(b"10 0 " + inner[5:])
    return build(
        obj(1, b"<< /Type /Catalog /Pages 2 0 R /OpenAction 4 0 R /Names << /EmbeddedFiles 6 0 R >> >>"),
        obj(2, b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>"),
        obj(3, b"<< /Type /Page /Parent 2 0 R /Annots [10 0 R] >>"),
        obj(4, b"<< /S /J#61vaScript /JS 5 0 R >>"),
        obj(5, b"<< /Length %d /Filter /FlateDecode >>" % len(js), js),
        obj(6, b"<< /Names [(a.exe) 7 0 R] >>"),
        obj(7, b"<< /Type /Filespec /F (a.exe) /UF <FEFF0061002E006500780065> /EF << /F 8 0 R >> >>"),
        obj(8, b"<< /Type /EmbeddedFile /Subtype /application#2Fx-msdownload /Filter /AHx >>", b"4d5a9000>"),
        obj(9, b"<< /Type /ObjStm /N 1 /First 5 /Filter /FlateDecode >>", objstm),
        obj(11, b"<< /Producer (Evil\\033[2J Maker) /Creator (x) >>"),
        trailer=b"trailer\n<< /Root 1 0 R /Info 11 0 R >>\n%%EOF\nMZ-appended",
    )


def test_lexer_strings_names_filters():
    assert pdf_lex.literal_string(b"(a\\(b\\)c (n) \\101\\n)", 0) == (b"a(b)c (n) A\n", 20)
    assert pdf_lex.hex_string(b"<48 6>", 0) == (b"H`", 6)
    assert pdf_lex.normalise_names(b"/J#61vaScript /OK") == (b"/JavaScript /OK", True)
    assert pdf_lex.normalise_names(b"/a#2Fb") == (b"/a#2Fb", True)
    assert pdf_lex.value_after(b"/S /URI /URI (u)", b"URI") == ("str", b"u")
    assert pdf_lex.filters(b"<< /Filter [/AHx /Fl] >>") == [b"AHx", b"Fl"]
    assert pdf_lex.text(b"\xfe\xff\x00a\x00b") == "ab"


def test_structure_findings_and_extracts():
    p = preview(evil_pdf(), "x.pdf")
    assert p.plugin == "pdf"
    props = dict(map(tuple, p.blocks[0]["items"]))
    assert props["pages"] == 1 and props["version"] == "1.7" and props["objects"] == 11
    assert any("\\u001b[2J" in str(v) for v in props.values())
    found = {f["kind"]: f for f in p.blocks[1]["items"]}
    assert found["auto_javascript"]["severity"] == "high"
    for kind in ("JS", "JavaScript", "OpenAction", "EmbeddedFile", "URI", "ObjStm", "obfuscated_names",
                 "trailing_data"):
        assert kind in found, kind
    titles = {b.get("title"): b for b in p.blocks}
    assert titles["Links (not opened)"]["rows"][0] == ["http://evil.example/(p)", "obj 10 0 (in object stream)"]
    name, size, sha, sub, _ = titles["Embedded files (not extracted)"]["rows"][0]
    assert (name, size, sub) == ("a.exe", 4, "application/x-msdownload")
    js = titles["JavaScript (shown as text, never run)"]
    assert "exportDataObject" in js["text"] and js["text"].startswith("// obj 4 0")


def test_bombs_and_garbage_do_not_crash():
    bomb = zlib.compress(bytes(64 << 20))
    data = build(obj(1, b"<< /JS 2 0 R >>"), obj(2, b"<< /Filter /FlateDecode >>", bomb),
                 obj(3, b"<< /Filter /FlateDecode >>", b"not zlib"), head=b"junk%PDF-1.4\n")
    p = preview(data, "b.pdf")
    found = {f["kind"] for f in p.blocks[1]["items"]}
    assert {"broken_streams", "header", "JS"} <= found
    assert kinds(preview(b"%PDF-1.4\n" + bytes(range(256)) * 50, "z.pdf"))[:2] == ["properties", "findings"]
    assert parse(b"1 0 obj << /Type /ObjStm /N 99 /First 999999 >> stream\nxx\nendstream endobj").objects


def test_pdf_written_by_pypdf_with_javascript():
    pypdf = pytest.importorskip("pypdf")
    import io

    w = pypdf.PdfWriter()
    w.add_blank_page(100, 100)
    from pypdf.actions import JavaScript

    w.add_open_action(JavaScript("app.alert('hi');"))
    w.add_uri(0, "https://example.org/", [0, 0, 10, 10])
    w.add_attachment("payload.bin", b"MZ")
    buf = io.BytesIO()
    w.write(buf)
    p = preview(buf.getvalue(), "w.pdf")
    found = {f["kind"] for f in p.blocks[1]["items"]}
    assert {"JS", "JavaScript", "URI", "document_javascript", "EmbeddedFile"} <= found
    assert any(b.get("title", "").startswith("JavaScript") and "app.alert" in b["text"] for b in p.blocks)
    files = [b for b in p.blocks if b.get("title", "").startswith("Embedded")][0]["rows"]
    assert files[0][:2] == ["payload.bin", 2]


def text_pdf(pages=("Hello PDF",)):
    """Two-pass writer: correct xref offsets so PDFium does not need to repair the file."""
    objs = [b"<< /Type /Catalog /Pages 2 0 R /OpenAction 3 0 R >>", None,
            b"<< /S /JavaScript /JS (app.alert\\(1\\)) >>",
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>"]
    kids = []
    for text in pages:
        stream = b"BT /F1 24 Tf 20 50 Td (%s) Tj ET" % text.encode()
        objs.append(b"<< /Length %d >>\nstream\n%s\nendstream" % (len(stream), stream))
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 300 100] /Contents %d 0 R "
                    b"/Resources << /Font << /F1 4 0 R >> >> >>" % (len(objs)))
        kids.append(b"%d 0 R" % len(objs))
    objs[1] = b"<< /Type /Pages /Kids [%s] /Count %d >>" % (b" ".join(kids), len(kids))
    out, offsets = bytearray(b"%PDF-1.7\n"), []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i, body)
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def test_page_rendered_to_pixels_with_text_and_pages():
    pytest.importorskip("pypdfium2")
    from analizator.preview import run as prun
    from analizator.preview.plugin import Options
    from analizator.preview.validate import Collector
    from tests.test_preview import MemSource

    data = text_pdf(("Hello PDF", "Second page"))
    p = preview(data, "t.pdf")
    nav = [b for b in p.blocks if b["type"] == "nav"][0]
    assert (nav["page"], nav["pages"]) == (0, 2)
    img = [b for b in p.blocks if b["type"] == "image"][0]
    assert img["width"] == 1200 and len(img["rgba"]) == img["width"] * img["height"] * 4
    assert any(px != 255 for px in img["rgba"][::4])  # something was drawn
    texts = [b["text"] for b in p.blocks if b["type"] == "text"]
    assert any("Hello PDF" in t for t in texts)
    col = Collector()
    prun.emit(prun.render(MemSource(data, "t.pdf"), "pdf", Options(page=1)), "/t.pdf", col.add)
    second = col.result()
    assert any("Second page" in b.get("text", "") for b in second.blocks)
    assert [b for b in second.blocks if b["type"] == "nav"][0]["page"] == 1


def test_broken_pdf_page_view_is_an_error_block():
    pytest.importorskip("pypdfium2")
    p = preview(b"%PDF-1.4\n1 0 obj << /Type /Catalog >> endobj\n%%EOF", "b.pdf")
    assert kinds(p)[:3] == ["properties", "findings", "error"]
