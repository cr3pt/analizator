import gzip
from pathlib import Path

import pytest

from analizator.preview.pst import SourceFile
from tests.test_preview import MemSource, kinds, preview

pytest.importorskip("pypff")
DATA = Path(__file__).parent / "data" / "javalibpst"


def load(name):
    return gzip.decompress((DATA / name).read_bytes())


def by_title(p):
    return {b.get("title"): b for b in p.blocks}


def test_pst_folders_messages_and_attachments():
    p = preview(load("dist-list.pst.gz"), "dist-list.pst")
    assert p.plugin == "pst"
    t = by_title(p)
    props = dict(map(tuple, t["Outlook data file"]["items"]))
    assert (props["type"], props["encryption"], props["messages"]) == ("PST", "compressible", 4)
    assert ["/Top of Personal Folders/Calendar", 1] in t["Folders"]["rows"]
    assert t["Messages"]["rows"][0][4] == "Test appointment"
    att = t["Attachments (not extracted)"]["rows"]
    assert [r[1] for r in att] == [928, 900] and len(att[0][2]) == 64
    assert t["Body (plain text)"]["text"] == "This is a complete test\n"


def test_ost_message_pages_and_headers():
    from analizator.preview import run as prun
    from analizator.preview.plugin import Options
    from analizator.preview.validate import Collector

    data = load("example-2013.ost.gz")
    col = Collector()
    prun.emit(prun.render(MemSource(data, "x.ost"), "auto", Options(page=2)), "/x.ost", col.add)
    t = by_title(col.result())
    assert dict(map(tuple, t["Outlook data file"]["items"]))["type"] == "OST"
    assert dict(map(tuple, t["Message 3"]["items"]))["subject"] == "Test 2"
    first = by_title(preview(data, "x.ost"))
    assert first["Transport headers"]["text"].startswith("Return-Path: <arc.test1@")


def test_source_file_and_garbage():
    f = SourceFile(MemSource(b"0123456789"))
    assert f.read(3) == b"012" and f.seek(-2, 2) == 8 and f.read() == b"89" and f.tell() == 10
    assert kinds(preview(b"!BDN" + bytes(5000), "bad.pst"))[-1] == "error"
