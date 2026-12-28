"""T-055b/c: mail stores found by the scan (detector `mail`), mbox read in place, the GUI Mail tab."""
import gzip
import os
from pathlib import Path

import pytest

from analizator.contracts.types import FileEntry
from analizator.plugins.standard.mail_stores import scan_mail, sniff
from analizator.preview import mbox
from analizator.preview import run as prun
from analizator.preview.plugin import NOLIST, Options
from analizator.preview.validate import Collector
from tests.test_preview import MemSource
from tests.test_preview_mail import message

OST = gzip.decompress((Path(__file__).parent / "data" / "javalibpst" / "example-2013.ost.gz").read_bytes())
MBOX = b"".join(b"From a@b Sat Dec 12 1%d:00:00 2026\n" % i + message(f"Temat {i}") + b"\n" for i in range(3))
EMLX = b"%d\n" % len(message("Apple")) + message("Apple") + b"<?xml version='1.0'?><plist><dict/></plist>"
TB = "/Users/a/AppData/Roaming/Thunderbird/Profiles/x.default/Mail/Local Folders"
APPLE = "/Users/a/Library/Mail/V10/ID/INBOX.mbox/ID2/Data/Messages"
FILES = {f"{TB}/Inbox": MBOX, f"{TB}/Inbox.msf": b"// <!-- <mdb:mork", f"{TB}/notes.txt": b"From me\nhello",
         "/Users/a/AppData/Local/Microsoft/Outlook/a@b.ost": OST, f"{APPLE}/1.emlx": EMLX, f"{APPLE}/2.emlx": EMLX,
         "/Users/a/Desktop/fake.pst": b"MZ\x90\x00", "/var/mail/root": MBOX, "/x/a.eml": message(),
         "/x/m.msg": Path("tests/data/poi/quick.msg").read_bytes()}


class FakeFs:
    fs_type = "fake"

    def _entry(self, p):
        return FileEntry(p, 1, "file", len(FILES[p]), p != "/x/a.eml", mtime_ns=10**18)

    def walk(self, path="/"):
        """A directory's own entries first, then its subdirectories (like the real backends)."""
        base = path.rstrip("/")
        dirs = {"/".join(p.split("/")[:i]) for p in FILES for i in range(2, p.count("/") + 1)}
        subdirs = sorted(d for d in dirs if d.rsplit("/", 1)[0] == base)
        yield from (FileEntry(d, 2, "dir", 0) for d in subdirs)
        yield from (self._entry(p) for p in sorted(FILES) if p.rsplit("/", 1)[0] == base)
        for d in subdirs:
            yield from self.walk(d)

    def read(self, path, offset, size):
        return FILES[path][offset:offset + size]

    def stat(self, path):
        return self._entry(path)

    def xattrs(self, path):
        return {}


def test_detector_finds_stores_by_content():
    errors: list[str] = []
    found = list(scan_mail(FakeFs(), FakeFs().walk("/"), errors))
    arts = {a.source_path: a.data for a in found}
    assert errors == []
    assert arts[f"{TB}/Inbox"] == {"format": "mbox", "container": "file", "size": len(MBOX),
                                   "client": "Thunderbird", "deleted": False, "severity": "info"}
    assert arts["/Users/a/AppData/Local/Microsoft/Outlook/a@b.ost"]["format"] == "ost"
    assert arts[APPLE]["format"] == "emlx" and arts[APPLE]["files"] == 2 and arts[APPLE]["client"] == "Apple Mail"
    assert arts["/var/mail/root"]["client"] == "Unix mail spool"
    x = {a.data["format"]: a.data for a in found if a.source_path == "/x"}  # one store per folder and format
    assert x["eml"]["deleted"] == 1 and x["msg"]["files"] == 1 and x["msg"]["deleted"] == 0
    assert "/Users/a/Desktop/fake.pst" not in arts and f"{TB}/notes.txt" not in arts
    assert sniff(OST[:4096], "x") == "ost" and sniff(b"!BDN\0\0\0\0SM", "x") == "pst"


def test_mbox_spans_across_chunks(monkeypatch):
    monkeypatch.setattr(mbox, "CHUNK", 7)
    found = mbox.spans(MemSource(MBOX))
    monkeypatch.undo()
    assert found == mbox.spans(MemSource(MBOX)) and len(found) == 3
    assert b"Temat 1" in MBOX[found[1][0]:found[1][1]] and not MBOX[found[1][0]:].startswith(b"From ")


def render(data, name, **opts):
    col = Collector()
    prun.emit(prun.render(MemSource(data, name), "auto", Options(**opts)), "/" + name, col.add)
    return {b.get("title"): b for b in col.result().blocks}


def test_list_offset_and_nolist():
    t = render(MBOX, "Inbox", offset=1, page=2)
    assert [r[0] for r in t["Messages"]["rows"]] == [2, 3]
    assert dict(map(tuple, t["Message 3"]["items"]))["Subject"] == "Temat 2"
    t = render(MBOX, "Inbox", page=1, query=NOLIST)
    assert "Messages" not in t and "Message 2" in t
    pytest.importorskip("pypff")
    t = render(OST, "a.ost", offset=1)
    assert t["Messages"]["rows"][0][0] == 2 and "Folders" in t
    assert "Messages" not in render(OST, "a.ost", query=NOLIST, page=1)


# -- GUI --------------------------------------------------------------------------------------
@pytest.fixture
def win(tmp_path, monkeypatch):
    pytest.importorskip("PySide6")
    os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")
    from PySide6.QtWidgets import QApplication

    from analizator import commands_fs
    from analizator.gui.app import MainWindow

    QApplication.instance() or QApplication([])
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    img = tmp_path / "blank.dd"
    img.write_bytes(bytes(64 * 512))
    w = MainWindow(str(img))
    yield w
    w.close()


def store_index(win, path):
    rows = win.mail.view.stores.model.rows
    return next(i for i, r in enumerate(rows) if r["path"] == path)


@pytest.mark.integration
def test_mail_tab_appears_after_scan_and_browses(win, tmp_path):
    from analizator.casedb import CaseDB

    tabs = win.tabs
    assert tabs.indexOf(win.mail.view) < 0  # no mail yet: no tab
    image = win.image
    assert win.new_case(str(tmp_path / "c"))
    # Switching cases deliberately closes the old evidence session. The synthetic
    # artifacts below have no registered image, so reopen their backing store.
    assert win.session is None
    win.load_image(image)
    assert win.session is not None
    assert tabs.indexOf(win.mail.view) < 0
    db = CaseDB(str(win.case.dir / "case.db"))
    for art in scan_mail(FakeFs(), FakeFs().walk("/"), []):
        db.add_artifact(art)
    db.close()
    win.refresh_artifacts()
    i = tabs.indexOf(win.mail.view)
    assert i == tabs.indexOf(win.files) + 1 and tabs.tabText(i).endswith("(6)")
    view = win.mail.view
    view.stores.view.selectRow(store_index(win, f"{TB}/Inbox"))
    assert [r["subject"] for r in view.messages.model.rows] == ["Temat 0", "Temat 1", "Temat 2"]
    assert "messages: 3" in view.info.text()
    view.messages.view.selectRow(2)
    assert view.preview.page_label.text() == "message 3 / 3"
    view.preview.prev_btn.click()
    assert view.preview.page_label.text() == "message 2 / 3"
    view.stores.view.selectRow(store_index(win, APPLE))
    assert [r["file"] for r in view.messages.model.rows] == ["1.emlx", "2.emlx"]
    view.messages.view.selectRow(1)
    from PySide6.QtWidgets import QLabel

    assert "Apple Mail" in [lb.text() for lb in view.preview.body.findChildren(QLabel)]
    if __import__("importlib").util.find_spec("pypff"):
        view.stores.view.selectRow(store_index(win, "/Users/a/AppData/Local/Microsoft/Outlook/a@b.ost"))
        assert "type: OST" in view.info.text() and view.messages.model.rows


@pytest.mark.integration
def test_mail_file_opened_in_files_tab_adds_the_tab(win):
    fv = win.files
    fv.tabs.setCurrentWidget(fv.preview_view)
    assert win.files.reveal("/var/mail/root")
    i = win.tabs.indexOf(win.mail.view)
    assert i > 0 and win.tabs.tabText(i).endswith("(1)")
    assert win.mail.view.stores.model.rows[0]["format"] == "MBOX"
    win.load_image(win.image)  # another image: stores found while browsing go away
    assert win.tabs.indexOf(win.mail.view) < 0
