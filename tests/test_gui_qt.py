"""Offscreen smoke tests for the PySide6 front end (skipped when PySide6 is not installed)."""
import os
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QLabel, QMessageBox

from analizator import commands_fs
from analizator.contracts.types import FileEntry
from analizator.gui import model
from analizator.gui.app import MainWindow

pytestmark = pytest.mark.integration
NS = 1_000_000_000
TREE = {
    "/docs": ("dir", b"", NS), "/docs/a.txt": ("file", b"hello", 2 * NS),
    "/evil\x1b[31mname": ("file", b"zz", 3 * NS), "/bin.dat": ("file", bytes(40), 4 * NS),
}


class FakeFs:
    fs_type = "fake"

    def _entry(self, p):
        kind, data, ts = TREE[p]
        return FileEntry(p, 1, kind, len(data), True, mtime_ns=ts)

    def walk(self, path="/"):
        base = path.rstrip("/")
        for p in sorted(x for x in TREE if x.rsplit("/", 1)[0] == base):
            yield self._entry(p)

    def read(self, path, offset, size):
        return TREE[path][1][offset : offset + size]

    def stat(self, path):
        return self._entry(path)

    def xattrs(self, path):
        return {}


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.fixture
def window(qapp, tmp_path, monkeypatch):
    # Synthetic filesystem fixture: no native worker is needed for the empty image's partition list.
    monkeypatch.setattr(model, "scan_partitions", lambda _: SimpleNamespace(partitions=()))
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: FakeFs())
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)  # FakeFs lives in this process
    img = tmp_path / "blank.dd"
    img.write_bytes(bytes(64 * 512))
    win = MainWindow(str(img))
    yield win
    win.close()


def top_names(win):
    return [win.files.tree.topLevelItem(i).text(0) for i in range(win.files.tree.topLevelItemCount())]


def test_tree_lazy_expand_preview_and_plain_text(window):
    names = top_names(window)
    assert names[0] == "docs" and all("\x1b" not in n for n in names)
    docs = window.files.tree.topLevelItem(0)
    assert docs.child(0).text(0) == "..."
    docs.setExpanded(True)
    assert [docs.child(i).text(0) for i in range(docs.childCount())] == ["a.txt"]
    window.files.tree.setCurrentItem(docs.child(0))
    assert window.files.tabs.currentWidget() is window.files.tabs.preview_view
    assert window.files.hex_view.src is None
    window.files.tabs.setCurrentWidget(window.files.hex_view)
    assert "68 65 6c 6c 6f" in window.files.hex_view.toPlainText()
    assert window.files.text_view.toPlainText() == "hello"
    assert "kind: file" in window.files.meta_view.toPlainText()


def test_binary_preview_and_every_label_is_plain(window):
    for i in range(window.files.tree.topLevelItemCount()):
        if window.files.tree.topLevelItem(i).text(0) == "bin.dat":
            window.files.tree.setCurrentItem(window.files.tree.topLevelItem(i))
    pane = window.files.text_pane
    window.files.tabs.setCurrentWidget(pane)
    assert pane.stack.currentWidget() is pane.ascii_view and pane.mode.currentIndex() == pane.ASCII
    assert pane.ascii_view.toPlainText().startswith("00000000  " + "." * 16)
    from PySide6.QtCore import Qt
    assert all(lbl.textFormat() == Qt.TextFormat.PlainText for lbl in window.findChildren(QLabel))


def test_bad_image_shows_error_without_crashing(window, tmp_path, monkeypatch):
    shown = []
    monkeypatch.setattr(QMessageBox, "exec", lambda self: shown.append(self.text()) or 0)
    window.load_image(str(tmp_path / "missing.dd"))
    assert shown and window.session is None


def test_filter_values_are_literal_in_tooltips(qapp):
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QTextDocument

    from analizator.gui.filter_popup import FilterPopup
    from analizator.gui.tables import FilterTable

    value = '<b>example</b> &amp; <img src="local">'
    table = FilterTable([("name", "Name")])
    table.set_rows([{"name": value}])
    popup = FilterPopup("Name", [(value, 1)], None)
    index = table.model.index(0, 0)
    assert index.data() == value
    for tip in (index.data(Qt.ItemDataRole.ToolTipRole), popup.list.item(0).toolTip()):
        assert "<img" not in tip and "<b>" not in tip
        document = QTextDocument()
        document.setHtml(tip)
        assert document.toPlainText() == value
    popup.close()
    table.close()
