import struct
from pathlib import Path

import pytest

from analizator.preview import ole_vba
from analizator.preview.ole_xls import boundsheets
from tests.test_preview import kinds, preview

pytest.importorskip("olefile")
POI = Path(__file__).parent / "data" / "poi"


def by_title(p):
    return {b.get("title"): b for b in p.blocks}


def load(name):
    return preview((POI / name).read_bytes(), name)


def test_doc_text_metadata_and_table_cells():
    p = load("simple-table.doc")
    assert p.plugin == "ole"
    t = by_title(p)
    props = dict(map(tuple, t["OLE2 document"]["items"]))
    assert props["type"] == "word" and props["author"] == "Bob Otterberg"
    assert "Cell 1,1\tCell 1,2" in t["Document text"]["text"]


def test_doc_and_xls_vba_source_as_text():
    for name, module in (("SimpleMacro.doc", "Macros/VBA/ThisDocument"), ("SimpleMacro.xls", "_VBA_PROJECT_CUR/VBA/Module1")):
        t = by_title(load(name))
        assert any(f["kind"] == "vba_macros" for f in t["Findings"]["items"])
        code = t["VBA macros (source shown as text, never run)"]["text"]
        assert f"' ===== {module} =====" in code and "Attribute VB_Name" in code


def test_xls_sheets_and_pages():
    from analizator.preview import run as prun
    from analizator.preview.plugin import Options
    from analizator.preview.validate import Collector
    from tests.test_preview import MemSource

    t = by_title(load("SampleSS.xls"))
    assert [r[1] for r in t["Sheets"]["rows"]] == ["First Sheet", "Sheet Number 2", "Sheet3"]
    assert t["Sheet: First Sheet (cached values, nothing recalculated)"]["rows"][0][:2] == [1, "Test spreadsheet"]
    col = Collector()
    data = (POI / "SampleSS.xls").read_bytes()
    prun.emit(prun.render(MemSource(data, "s.xls"), "ole", Options(page=1)), "/s", col.add)
    assert any(b.get("title", "").startswith("Sheet: Sheet Number 2") for b in col.result().blocks)


def test_outlook_msg():
    t = by_title(load("quick.msg"))
    props = dict(map(tuple, t["Outlook message"]["items"]))
    assert props["Subject"] == "Test the content transformer"
    assert t["Body (plain text)"]["text"].startswith("The quick brown fox")


def test_vba_decompression_vector_and_hostile_tokens():
    # MS-OVBA 3.2.3 example: "#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
    packed = bytes.fromhex("01 2F B0 00 23 61 61 61 62 63 64 65 82 66 00 70 61 67 68 69 6A 01 38 08 61 6B 6C 00 30"
                           " 6D 6E 6F 70 06 71 02 70 04 10 72 73 74 75 76 10 77 78 79 7A 00 3C")
    assert ole_vba.decompress(packed) == b"#aaabcdefaaaaghijaaaaaklaaamnopqaaaaaaaaaaaarstuvwxyzaaa"
    with pytest.raises(ole_vba.VbaError):
        ole_vba.decompress(b"\x01\x05\xb0\x01\x00\xf0")  # copy token before any output
    with pytest.raises(ole_vba.VbaError):
        ole_vba.decompress(b"\x00abc")
    found = ole_vba.findings('Sub AutoOpen()\n Shell "powershell -enc x"\nEnd Sub', "m")
    assert [(f["severity"], f["kind"]) for f in found] == [("high", "vba_autoexec"), ("high", "vba_suspicious")]


def test_boundsheet_macro_and_hidden_flags():
    def rec(rid, body):
        return struct.pack("<HH", rid, len(body)) + body

    wb = rec(0x0085, b"\0\0\0\0" + bytes([1, 1]) + bytes([4, 0]) + b"Auto") + rec(0x000A, b"")
    assert boundsheets(wb) == [("Auto", 1, 1)]


def test_garbage_ole_is_an_error():
    data = b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" + bytes(600)
    assert kinds(preview(data, "x.doc"))[-1] == "error"
