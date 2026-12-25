"""Paged hex/ASCII view and the separate preview window (T-062), offscreen."""
import os
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtCore import QPoint, QPointF, Qt
from PySide6.QtGui import QWheelEvent
from PySide6.QtWidgets import QApplication

from analizator import commands_fs
from analizator.contracts.types import FileEntry
from analizator.gui import dump_view, model
from analizator.gui.app import MainWindow
from analizator.gui.dump_view import ROW, FileBytes, ascii_dump, parse_offset

pytestmark = pytest.mark.integration
BIG = bytes(range(256)) * 1200  # 300 KiB, larger than the first chunk
TREE = {"/big.bin": ("file", BIG), "/t.txt": ("file", b"line\n" * 20), "/d": ("dir", b"")}


class FakeFs:
    fs_type = "fake"

    def __init__(self) -> None:
        self.reads: list[tuple[int, int]] = []

    def _entry(self, p):
        kind, data = TREE[p]
        return FileEntry(p, 1, kind, len(data), True, mtime_ns=1)

    def walk(self, path="/"):
        base = path.rstrip("/")
        for p in sorted(x for x in TREE if x.rsplit("/", 1)[0] == base):
            yield self._entry(p)

    def read(self, path, offset, size):
        self.reads.append((offset, size))
        return TREE[path][1][offset : offset + size]

    def stat(self, path):
        if path not in TREE:
            raise FileNotFoundError(path)
        return self._entry(path)

    def xattrs(self, path):
        return {}


@pytest.fixture
def win(tmp_path, monkeypatch):
    QApplication.instance() or QApplication([])
    fs = FakeFs()
    # Synthetic filesystem fixture: no native worker is needed for the empty image's partition list.
    monkeypatch.setattr(model, "scan_partitions", lambda _: SimpleNamespace(partitions=()))
    monkeypatch.setattr(commands_fs, "FS_FACTORY", lambda img, part: fs)
    monkeypatch.setattr(commands_fs, "USE_WORKER", False)
    img = tmp_path / "blank.dd"
    img.write_bytes(bytes(64 * 512))
    w = MainWindow(str(img))
    w.fake_fs = fs
    yield w
    w.close()


def test_helpers():
    assert ascii_dump(b"AB\x00\xffcd", 0x10) == "00000010  AB..cd"
    assert parse_offset("0x1F0") == parse_offset("1f0h") == parse_offset("496") == 496
    assert parse_offset("zz") is None
    calls = []
    src = FileBytes(lambda o, n: calls.append((o, n)) or BIG[o : o + n], len(BIG))
    assert src.size == len(BIG) and calls == [(0, dump_view.FIRST_CHUNK)]
    assert src.read(100, 16) == BIG[100:116] and len(calls) == 1  # served from the first chunk
    assert src.read(len(BIG) - 8, 64) == BIG[-8:] and len(calls) == 2
    assert src.read(len(BIG) - 100, 16) == BIG[-100:-84] and len(calls) == 2
    small = FileBytes(lambda o, n: b"abc"[o : o + n], 10**9)  # short first read = whole file
    assert small.size == 3 and small.read(3, 10) == b""


def test_rows_limit_scroll_and_goto(win):
    view = win.files.open_window("/big.bin").tabs.hex_view
    view.rows.setValue(10)
    lines = view.toPlainText().splitlines()
    assert len(lines) == 10 and lines[0].startswith("00000000  00 01 02")
    assert view.bar.maximum() == len(BIG) // ROW - 10 and view.bar.pageStep() == 10
    view.bar.setValue(view.bar.maximum())  # last page, past the first chunk
    lines = view.toPlainText().splitlines()
    assert len(lines) == 10 and lines[-1].startswith(f"{len(BIG) - ROW:08x}")
    view.goto.setText("0x100")
    view.goto.returnPressed.emit()
    assert view.toPlainText().startswith("00000100  00 01 02") and "0x100-0x19f" in view.where.text()
    reads = len(win.fake_fs.reads)
    for _ in range(5):
        view.scroll_rows(1)
    assert len(win.fake_fs.reads) == reads  # scrolling inside the cached chunk starts no new read


def test_fit_window_follows_height_and_wheel_pages(win):
    pw = win.files.open_window("/big.bin")
    view = pw.tabs.hex_view
    assert view.rows.value() == 0 and view.rows.text() == "Fit window"
    pw.resize(900, 400)
    QApplication.processEvents()
    short = len(view.toPlainText().splitlines())
    pw.resize(900, 900)
    QApplication.processEvents()
    tall = len(view.toPlainText().splitlines())
    assert 1 <= short < tall == view.visible_rows()
    assert view.text.verticalScrollBar().maximum() == 0  # everything shown fits, no inner scroll
    vp = view.text.viewport()
    wheel = QWheelEvent(QPointF(5, 5), QPointF(vp.mapToGlobal(QPoint(5, 5))), QPoint(0, 0), QPoint(0, -120),
                        Qt.MouseButton.NoButton, Qt.KeyboardModifier.NoModifier, Qt.ScrollPhase.NoScrollPhase, False)
    QApplication.sendEvent(vp, wheel)
    assert view.bar.value() == dump_view.WHEEL_ROWS


def test_text_tab_binary_is_ascii_column_and_text_stays_text(win):
    pane = win.files.open_window("/big.bin").tabs.text_pane
    assert pane.stack.currentWidget() is pane.ascii_view
    first = pane.ascii_view.toPlainText().splitlines()[2]  # bytes 0x20..0x2f
    assert first == "00000020   !\"#$%&'()*+,-./"
    pane = win.files.open_window("/t.txt").tabs.text_pane
    assert pane.stack.currentWidget() is pane.text_view and pane.text_view.toPlainText() == "line\n" * 20
    pane.mode.setCurrentIndex(pane.ASCII)
    assert pane.stack.currentWidget() is pane.ascii_view and "line.line" in pane.ascii_view.toPlainText()


def test_double_click_opens_window_and_reload_closes_them(win):
    tree = win.files.tree
    item = next(tree.topLevelItem(i) for i in range(tree.topLevelItemCount()) if tree.topLevelItem(i).text(0) == "big.bin")
    win.files._double_click(item, 0)
    folder = next(tree.topLevelItem(i) for i in range(tree.topLevelItemCount()) if tree.topLevelItem(i).text(0) == "d")
    win.files._double_click(folder, 0)  # a directory opens nothing
    assert [w.path for w in win.files.windows] == ["/big.bin"]
    pw = win.files.windows[0]
    assert pw.isVisible() and "big.bin" in pw.windowTitle()
    assert win.files.open_window("/missing") is None and win.files.open_window("/d") is None
    win.files.clear()
    assert win.files.windows == [] and not pw.isVisible()


def test_find_and_filter_preview(win):
    from analizator.gui.preview_view import table

    view = table(["key", "n"], [["alpha", 1], ["beta", 2]])
    view.set_filter(0, "ALP")
    assert not view.isRowHidden(0) and view.isRowHidden(1)
    view.set_filter(1, "2")
    assert view.isRowHidden(0)
    view.set_filter(0, "")
    assert not view.isRowHidden(1)
    pw = win.files.open_window("/big.bin")
    h = pw.tabs.header
    h.mode.setCurrentIndex(2)
    h.query.setText("fe ff 00")
    h.find_next()
    assert h.status.text() == "0xfe"
    assert h.title.text() == "big.bin"
    assert h.location.accessibleName() == "/big.bin"
