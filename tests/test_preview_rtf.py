"""T-055a: RTF preview (own parser), compressed RTF of Outlook messages."""
import olefile
import pytest

from analizator.preview.plugin import PreviewError
from analizator.preview.rtf import probe, to_text
from analizator.preview.rtf_lzfu import decompress
from analizator.preview.rtf_parse import parse
from tests.test_preview import preview

DOC = rb"""{\rtf1\ansi\ansicpg1250\deff0{\fonttbl{\f0 Arial;}}{\colortbl;\red0;}{\*\generator Riched20 10.0;}
{\info{\title Raport}{\author Jan}{\creatim\yr2026\mo12\dy1\hr10\min5}}
\uc1\pard Za\'bf\'f3\'b3\'e6 g\u281?\'9cl\par Tab\tab end {\b bold}\par
{\field{\*\fldinst HYPERLINK "https://evil.example/x"}{\fldrslt link}}\par
{\field{\*\fldinst DDEAUTO c:\\windows\\system32\\cmd.exe "/k calc"}{\fldrslt x}}
{\pict\pngblip\picw10\pich20 89504e47}{\*\bkmkstart secret}
{\object\objemb\objupdate{\*\objclass Equation.3}{\*\objdata 01050000020000000b0000004571756174696f6e2e3300}
{\result{\pict\wmetafile8 00}}}\bin3 {}}x}"""
# MS-OXRTFCP 3.1.1 example: compressed "{\rtf1\ansi\ansicpg1252\pard hello world}\r\n"
LZFU = bytes.fromhex("2d0000002b0000004c5a4675f1c5c7a703000a00726370673132354232"
                     "0af32068656c090020627705b06c647d0a800fa0")


def by_title(p):
    return {b.get("title"): b for b in p.blocks}


def test_parser_text_info_fields_objects():
    d = parse(DOC)
    assert d.plain() == "Zażółć gęśl\nTab\tend bold\nlink\nxx"  # second x: after the \\bin bytes
    assert d.info["title"] == "Raport" and d.info["generator"] == "Riched20 10.0;"
    assert d.info["creatim"] == "2026-12-01 10:05:00 (local time)"
    assert d.fields[0] == 'HYPERLINK "https://evil.example/x"' and d.fields[1].startswith("DDEAUTO")
    assert [p["format"] for p in d.pictures] == ["pngblip", "wmetafile"] and d.pictures[0]["size"] == 4
    assert d.objects[0]["class"] == "Equation.3" and d.objects[0]["update"] is True
    assert "secret" not in d.plain() and d.unbalanced == 0


def test_rtf_preview_findings_and_tables():
    p = preview(DOC, "a.rtf")
    assert p.plugin == "rtf"
    t = by_title(p)
    kinds = {f["kind"]: f["severity"] for f in t["Findings"]["items"]}
    assert kinds == {"rtf_dde": "high", "rtf_object": "high", "rtf_objupdate": "high", "rtf_bin": "low"}
    assert t["Embedded objects (not extracted)"]["rows"][0][2] == "Equation.3"
    assert ["HYPERLINK", "https://evil.example/x"] in t["Links and remote resources (not opened)"]["rows"]
    assert t["Text"]["text"].startswith("Zażółć")
    props = dict(map(tuple, t["RTF document"]["items"]))
    assert props["code page"] == 1250 and props["author"] == "Jan"


def test_nonstandard_header_package_and_hostile_input():
    pkg = bytes.fromhex("0105000002000000") + b"\x08\x00\x00\x00Package\x00" + b"\x00" * 8 + b"\x40\x00\x00\x00" \
        + b"\x02\x00evil.exe\x00C:\\tmp\\evil.exe\x00"
    data = b"{\\rtvpn{\\object\\objemb{\\*\\objdata " + pkg.hex().encode() + b"}}{\\*\\fldinst INCLUDEPICTURE " \
        b"\"http://x.example/a.png\"}"
    assert probe(data, "x.doc") == 90 and probe(b"{\\rtf1", "") == 95 and probe(b"hello", "a.txt") == 0
    t = by_title(preview(data, "x.doc"))
    kinds = {f["kind"]: f["severity"] for f in t["Findings"]["items"]}
    assert kinds["rtf_nonstandard_header"] == "medium" and kinds["rtf_object"] == "high"
    assert kinds["rtf_remote_include"] == "medium" and kinds["rtf_unbalanced"] == "low"
    row = t["Embedded objects (not extracted)"]["rows"][0]
    assert row[2] == "Package" and row[3] == "C:\\tmp\\evil.exe"
    for bad in (b"{\\rtf1" + b"{" * 5000, b"{\\rtf1\\u-99999999999 \\'zz\\bin99999999999 x}", b"{\\rtf1\\" ):
        assert preview(bad, "b.rtf").blocks  # no exception escapes
    assert {f["kind"] for f in by_title(preview(b"{\\rtf1" + b"{" * 5000, "d.rtf"))["Findings"]["items"]} >= {
        "rtf_deep_nesting"}


def test_encapsulated_html_becomes_text():
    h = (rb"{\rtf1\ansi\ansicpg1252\fromhtml1 {\fonttbl{\f0 Arial;}}{\*\htmltag19 <html>}{\*\htmltag34 <p>}"
         rb'\htmlrtf {\htmlrtf0 Hello &amp; world {\*\htmltag84 <a href="http://x.example">}\htmlrtf '
         rb"{\htmlrtf0 click{\*\htmltag92 </a>}\htmlrtf }\htmlrtf0 }\htmlrtf\par\htmlrtf0 {\*\htmltag244 </p>}}")
    text, links = to_text(h)
    assert text == "Hello & world click" and ["link", "http://x.example"] in links


def test_compressed_rtf_spec_vector_and_msg():
    assert decompress(LZFU) == b"{\\rtf1\\ansi\\ansicpg1252\\pard hello world}\r\n"
    with pytest.raises(PreviewError, match="CRC"):
        decompress(LZFU[:-1] + b"\x00")
    with pytest.raises(PreviewError):
        decompress(b"short")
    ole = olefile.OleFileIO("tests/data/poi/quick.msg")
    text, _ = to_text(decompress(ole.openstream("__substg1.0_10090102").read()))
    assert text == "The quick brown fox jumps over the lazy dog\n"


def test_msg_and_pst_fall_back_to_rtf_body(monkeypatch):
    from analizator.preview import ole_msg, pst

    class Msg:
        subject, plain_text_body, html_body, transport_headers, number_of_attachments = "s", None, None, None, 0
        rtf_body = rb"{\rtf1 only \b rtf\b0  body}"

    body = {b["title"]: b for b in pst.message_blocks(Msg(), "m")}["Body (plain text)"]["text"]
    assert body == "only rtf body"
    real = ole_msg._prop
    monkeypatch.setattr(ole_msg, "_prop", lambda o, base, tag: None if tag == "1000" else real(o, base, tag))
    blocks = ole_msg.msg_blocks(olefile.OleFileIO("tests/data/poi/quick.msg"))
    assert {b["title"]: b for b in blocks}["Body (plain text)"]["text"].startswith("The quick brown fox")
