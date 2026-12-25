"""Offscreen test of the safe preview tab (T-044a)."""
import io
import os
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import Qt
from PySide6.QtWidgets import QApplication, QLabel, QPlainTextEdit, QTableWidget

from analizator import commands_fs
from analizator.contracts.types import FileEntry
from analizator.gui import model
from analizator.gui.app import MainWindow

pytestmark = pytest.mark.integration
PIL = pytest.importorskip("PIL.Image")


def png():
    buf = io.BytesIO()
    PIL.new("RGB", (8, 4), (0, 0, 255)).save(buf, "PNG")
    return buf.getvalue()


from tests.test_preview_pdf import text_pdf  # noqa: E402


def sqlite_bytes(n=1500):
    import sqlite3

    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE t (id INTEGER PRIMARY KEY, v TEXT)")
    con.executemany("INSERT INTO t VALUES (?, ?)", [(i, f"v{i}") for i in range(1, n + 1)])
    con.commit()
    return con.serialize()


FILES = {"/a.txt": b"<b>bold</b>\x1b[31m", "/p.png": png(), "/x.bin": bytes(range(256)),
         "/t.pdf": text_pdf(("one", "two")), "/m.db": sqlite_bytes()}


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
    # Synthetic filesystem fixture: no native worker is needed for the empty image's partition list.
    monkeypatch.setattr(model, "scan_partitions", lambda _: SimpleNamespace(partitions=()))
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
    assert fv.tabs.currentWidget() is fv.preview_view
    fv.tabs.setCurrentWidget(fv.hex_view)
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
    assert fv._previewed == ("/a.txt", "text", 0, 0, "") and fv.preview_view.plugin() == "text"


def test_pdf_pages_navigation(win):
    pytest.importorskip("pypdfium2")
    fv = win.files
    fv.tabs.setCurrentWidget(fv.preview_view)
    select(win, "t.pdf")
    pv = fv.preview_view
    assert pv.next_btn.isVisibleTo(pv) and not pv.prev_btn.isEnabled() and pv.page_label.text() == "page 1 / 2"
    pv.next_btn.click()
    assert fv._previewed == ("/t.pdf", "auto", 1, 0, "") and pv.page_label.text() == "page 2 / 2"
    assert not pv.next_btn.isEnabled()


def test_database_rows_and_query(win):
    fv = win.files
    fv.tabs.setCurrentWidget(fv.preview_view)
    select(win, "m.db")
    bar = fv.preview_view.db_bar
    assert bar.isVisibleTo(fv.preview_view) and bar.rows_label.text() == "Rows: 1–1000 / 1500"
    assert not bar.prev_btn.isEnabled() and bar.next_btn.isEnabled() and '"t"' in bar.query_edit.placeholderText()
    bar.next_btn.click()
    assert fv._previewed == ("/m.db", "auto", 0, 1000, "") and bar.rows_label.text() == "Rows: 1001–1500 / 1500"
    bar.query_edit.setText("SELECT v FROM t WHERE id > 1498")
    bar.run_btn.click()
    assert bar.rows_label.text() == "Query result: 1–2 / 2" and bar.clear_btn.isEnabled()
    tables = fv.preview_view.body.findChildren(QTableWidget)
    assert any(t.rowCount() == 2 and t.item(1, 0).text() == "v1500" for t in tables)
    bar.query_edit.setText("DELETE FROM t")
    bar.run_btn.click()
    labels = [lb.text() for lb in fv.preview_view.body.findChildren(QLabel)]
    assert any("not authorized" in t for t in labels) and bar.query_edit.text() == "DELETE FROM t"
    bar.clear_btn.click()
    assert fv._previewed == ("/m.db", "auto", 0, 0, "") and bar.query_edit.text() == ""
    select(win, "a.txt")
    assert not bar.isVisibleTo(fv.preview_view)
