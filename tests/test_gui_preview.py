"""Offscreen test of the safe preview tab (T-044a)."""
import io
import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QPlainTextEdit, QTableWidget

from analizator import commands_fs
from analizator.contracts.types import FileEntry
from analizator.gui.app import MainWindow

pytestmark = pytest.mark.integration
PIL = pytest.importorskip("PIL.Image")


def png():
    buf = io.BytesIO()
    PIL.new("RGB", (8, 4), (0, 0, 255)).save(buf, "PNG")
    return buf.getvalue()


from tests.test_preview_pdf import text_pdf  # noqa: E402

FILES = {"/a.txt": b"<b>bold</b>\x1b[31m", "/p.png": png(), "/x.bin": bytes(range(256)),
         "/t.pdf": text_pdf(("one", "two"))}


class FakeFs:
    fs_type = "fake"

    def _entry(self, p):
        return FileEntry(p, 1, "file", len(FILES[p]), True, mtime_ns=1)

    def walk(self, path="/"):
        for p in sorted(FILES):
            yield self._entry(p)

    def read(self, path, offset, size):
        return FILES[path][offset:offset + size]

    def stat(self, path):
        return self._entry(path)

    def xattrs(self, path):
        return {}


@pytest.fixture
def win(tmp_path, monkeypatch):
    QApplication.instance() or QApplication([])
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    img = tmp_path / "blank.dd"
    img.write_bytes(bytes(64 * 512))
    w = MainWindow(str(img))
    yield w
    w.close()


def select(win, name):
    tree = win.files.tree
    for i in range(tree.topLevelItemCount()):
        if tree.topLevelItem(i).text(0) == name:
            tree.setCurrentItem(tree.topLevelItem(i))
            return
    raise AssertionError(name)


def test_preview_tab_is_lazy_and_plain(win):
    fv = win.files
    select(win, "a.txt")
    assert fv._previewed is None  # not loaded while another tab is shown
    fv.tabs.setCurrentWidget(fv.preview_view)
    text = fv.preview_view.body.findChildren(QPlainTextEdit)[0].toPlainText()
    assert text == "<b>bold</b>\\u001b[31m"
    for label in fv.preview_view.findChildren(QLabel):
        assert label.textFormat() == Qt.TextFormat.PlainText or not label.text()


def test_image_drawn_from_raw_pixels_and_plugin_switch(win):
    fv = win.files
    fv.tabs.setCurrentWidget(fv.preview_view)
    select(win, "p.png")
    pix = [lb.pixmap() for lb in fv.preview_view.body.findChildren(QLabel) if not lb.pixmap().isNull()]
    assert len(pix) == 1 and pix[0].width() == 8
    assert pix[0].toImage().pixelColor(0, 0).blue() == 255
    assert fv.preview_view.body.findChildren(QTableWidget)  # properties
    select(win, "x.bin")
    labels = [lb.text() for lb in fv.preview_view.body.findChildren(QLabel)]
    assert any("no safe preview" in t for t in labels)
    select(win, "a.txt")
    fv.preview_view.requested.emit("text", 0)
    assert fv._previewed == ("/a.txt", "text", 0) and fv.preview_view.plugin() == "text"


def test_pdf_pages_navigation(win):
    pytest.importorskip("pypdfium2")
    fv = win.files
    fv.tabs.setCurrentWidget(fv.preview_view)
    select(win, "t.pdf")
    pv = fv.preview_view
    assert pv.next_btn.isVisibleTo(pv) and not pv.prev_btn.isEnabled() and pv.page_label.text() == "page 1 / 2"
    pv.next_btn.click()
    assert fv._previewed == ("/t.pdf", "auto", 1) and pv.page_label.text() == "page 2 / 2"
    assert not pv.next_btn.isEnabled()
