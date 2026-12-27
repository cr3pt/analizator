"""Readable directory columns preserve the original forensic values."""
import os
from types import SimpleNamespace

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.gui.files_view import FULL_TEXT_ROLE, FilesView
from analizator.gui.i18n import language, set_language, tr
from analizator.gui.inspect_tools import copy_selection
from analizator.gui.model import Row
from analizator.timeutil import to_iso

STAMP = 1_767_023_283_123_456_700


def test_compact_file_tree_and_unambiguous_badclus_note(monkeypatch):
    app = QApplication.instance() or QApplication([])
    win = FilesView()
    win.resize(1100, 650)
    files = [
        Row("$BadClus:$Bad", "/$BadClus:$Bad", "file", 244_061_437_952, "", "", 8, (STAMP, None, None, STAMP)),
        Row("Data", "/Data", "dir", 0, "", "", 50, (STAMP, None, None, None)),
        Row("$BadClus:$Bad", "/Data/$BadClus:$Bad", "file", 7, "", "", 55),
    ]
    session = SimpleNamespace(tz="Europe/Warsaw", fs_type="ntfs", reference=lambda: (None, ""),
                              children=lambda path: files[:2] if path == "/" else files[2:])
    previous = language()
    set_language("en")
    try:
        # Relabeling is handled on restart, but row values and explanations are generated live.
        monkeypatch.setattr(win.tabs, "show_file", lambda *_: None)
        win.show()
        win.show_root(session)
        app.processEvents()
        tree = win.tree
        assert [i for i in range(tree.columnCount()) if not tree.isColumnHidden(i)] == [0, 1, 3]
        assert win.tree_zone.text() == "Europe/Warsaw"
        bad, folder = tree.topLevelItem(0), tree.topLevelItem(1)
        full = to_iso(STAMP, session.tz)
        assert bad.text(3) == full[:19].replace("T", " ")
        assert bad.toolTip(3) == full
        tree.setCurrentItem(bad)
        copy_selection(tree, FULL_TEXT_ROLE)
        assert full in app.clipboard().text()
        assert not win.ntfs_note.isHidden() and win.ntfs_note.text() == tr("BADCLUS_LOGICAL_SIZE")
        assert "Logical stream size" in bad.toolTip(1)

        folder.setExpanded(True)
        tree.setCurrentItem(folder.child(0))
        assert win.ntfs_note.isHidden()
        assert folder.child(0).toolTip(1) == ""
        win.details_toggle.setChecked(True)
        assert all(not tree.isColumnHidden(i) for i in range(tree.columnCount()))
        win.filters[2] = full[19:]  # fraction and zone still filter against ISO, not the display text
        win.details_toggle.setChecked(False)
        win.apply_dates()
        assert not tree.isColumnHidden(2) and not bad.isHidden()
        assert tree.isColumnHidden(4) and tree.isColumnHidden(5)
    finally:
        set_language(previous)
        win.close()


def test_badclus_defaults_to_allocation_preview_and_large_hex_is_lazy():
    from analizator.gui.dump_view import ROW
    from analizator.gui.file_tabs import FileTabs
    from analizator.preview.validate import Preview

    app = QApplication.instance() or QApplication([])
    size = 244_061_437_952
    reads = []
    summaries = []

    def data(path, at, length):
        reads.append((path, at, length))
        return bytes(min(size - at, length))

    def preview(*args):
        summaries.append(args)
        return Preview()

    session = SimpleNamespace(fs_type="ntfs", metadata=lambda _: {"kind": "file", "size": size},
                              safe_preview=preview, preview=data)
    tabs = FileTabs()
    path = "/$BadClus:$Bad"
    try:
        tabs.show_file(session, path)
        assert tabs.currentWidget() is tabs.preview_view
        assert summaries == [(path, "auto", 0, 0, "")] and reads == []

        tabs.setCurrentWidget(tabs.hex_view)
        hexview = tabs.hex_view
        assert reads
        assert hexview.bar.maximum() <= 2**31 - 1
        exact = 143_287_017_504
        hexview.goto.setText(str(exact))
        hexview._goto()
        assert hexview.where.text().startswith(f"0x{exact:x}-")
        hexview.scroll_rows(1)
        assert hexview.where.text().startswith(f"0x{exact + ROW:x}-")
        hexview.bar.setValue(hexview.bar.maximum())
        assert hexview.where.text().startswith(f"0x{size - ROW * hexview.visible_rows():x}-")
        app.processEvents()
    finally:
        tabs.close()


def test_narrow_file_list_gives_preview_space_without_changing_selection(monkeypatch):
    from PySide6.QtCore import Qt

    app = QApplication.instance() or QApplication([])
    win = FilesView()
    win.resize(1240, 620)
    node = Row("report.txt", "/report.txt", "file", 12, "", "", 1, (STAMP,)*4)
    session = SimpleNamespace(tz=None, fs_type="ntfs", reference=lambda: (None, ""), children=lambda _: [node])
    try:
        monkeypatch.setattr(win.tabs, "show_file", lambda *_: None)
        win.show()
        win.show_root(session)
        app.processEvents()
        assert win.reveal("/report.txt")
        win.filters[3] = "2025"
        win.apply_dates()
        before = win.sizes()
        win.compact_button.click()
        app.processEvents()
        assert win.compact_button.arrowType() == Qt.ArrowType.RightArrow
        assert win.search_bar.isHidden() and win.dates.isHidden()
        assert not win.filtered_note.isHidden()
        assert [i for i in range(win.tree.columnCount()) if not win.tree.isColumnHidden(i)] == [0]
        after = win.sizes()
        assert after[1] > before[1] and after[1] > after[0]
        assert win.current_path() == "/report.txt"
        win.compact_button.click()
        app.processEvents()
        assert win.compact_button.arrowType() == Qt.ArrowType.LeftArrow
        assert not win.search_bar.isHidden() and win.dates.isHidden()
        assert win.filters_button.text() == tr("Filters • active")
        win.filters_button.click()
        assert not win.dates.isHidden()
        assert not win.tree.isColumnHidden(3)
        assert win.current_path() == "/report.txt" and win.filters == {3: "2025"}
        assert abs(win.sizes()[0] - before[0]) <= 3
    finally:
        win.close()


def test_case_dock_restores_from_toolbar_after_collapsing(tmp_path):
    from PySide6.QtWidgets import QDockWidget, QToolBar

    from analizator.gui.app import MainWindow

    app = QApplication.instance() or QApplication([])
    win = MainWindow()
    try:
        win.show()
        app.processEvents()
        assert not win.case_panel_action.isEnabled()
        assert win.new_case(str(tmp_path / "panel"))
        assert win.case_dock.isVisible() and win.case_panel_action.isChecked()
        assert not win.case_dock.features() & QDockWidget.DockWidgetFeature.DockWidgetClosable
        toolbar = win.findChild(QToolBar, "main")
        assert win.case_panel_action in toolbar.actions()
        win.case_fold.click()
        assert win.case_dock.isHidden() and not win.case_panel_action.isChecked()
        win._update_actions()  # refreshes must not reopen an explicitly collapsed panel
        assert win.case_dock.isHidden() and win.case_panel_action.isEnabled()
        win.case_panel_action.trigger()
        assert win.case_dock.isVisible() and win.case_panel_action.isChecked()
    finally:
        win.close()


def test_workspace_identifies_open_image_partition_and_selection(monkeypatch):
    from PySide6.QtCore import Qt
    from PySide6.QtGui import QTextDocument

    app = QApplication.instance() or QApplication([])
    win = FilesView()
    win.resize(1150, 675)
    folder = Row("docs", "/docs", "dir", 0, "", "", 1)
    item = Row("a.txt", "/docs/a.txt", "file", 12, "", "", 2)
    session = SimpleNamespace(
        image_path="/media/evidence/<tag>" + "x" * 250 + ".E01",
        partition_index=9, tz=None, fs_type="ntfs", reference=lambda: (None, ""),
        children=lambda path: [folder] if path == "/" else [item],
        metadata=lambda path: {"kind": "dir" if path == "/docs" else "file", "size": 12},
    )
    try:
        from analizator.preview.validate import Preview

        monkeypatch.setattr(win.tabs.preview_view, "show_preview", lambda *_: None)
        session.safe_preview = lambda *_: Preview()
        win.show()
        win.show_root(session, snapshot="VSS 2")
        app.processEvents()
        assert win.source.textFormat() == Qt.TextFormat.PlainText
        assert "<tag>" not in win.source.toolTip()
        document = QTextDocument()
        document.setHtml(win.source.toolTip())
        assert document.toPlainText() == session.image_path
        assert win.width() == 1150
        assert tr("Partition {}").format(9) in win.source_scope.accessibleName()
        assert "VSS 2" in win.source_scope.accessibleName()
        assert win.dates.isHidden()
        assert win.reveal("/docs/a.txt")
        assert win.location.accessibleName() == tr("Folder: {}").format("/docs")
        assert win.tabs.header.title.accessibleName() == "a.txt"
        assert win.tabs.header.location.accessibleName() == "/docs/a.txt"
        assert win.tabs.currentWidget() is win.tabs.preview_view
        assert win.hex_view.src is None

        win.set_hidden({"/irrelevant"})
        assert win.tabs.path == "/docs/a.txt"
        assert "VSS 2" in win.source_scope.accessibleName()
        win.clear()
        assert win.source_scope.isHidden()
        assert win.tabs.header.location.isHidden()
        assert win.source.accessibleName() == tr("No volume open")
    finally:
        win.close()


def test_file_search_toolbar_controls_share_height(qtbot):
    from PySide6.QtWidgets import QPushButton

    win = FilesView()
    qtbot.addWidget(win)
    win.resize(1100, 650)
    win.show()
    row = win.search_bar.layout()
    controls = [row.itemAt(i).widget() for i in range(row.count())]
    assert len(controls) == 5
    assert isinstance(win.filters_button, QPushButton) and win.filters_button.isCheckable()

    def aligned():
        assert len({(control.y(), control.height()) for control in controls}) == 1

    qtbot.waitUntil(aligned)
    initial_height = win.filters_button.height()
    font = win.search_bar.font()
    font.setPointSize(max(10, font.pointSize()) + 8)
    win.search_bar.setFont(font)
    qtbot.waitUntil(lambda: win.filters_button.height() > initial_height)
    qtbot.waitUntil(aligned)
    win.filters_button.click()
    assert win.filter_panel.isVisible()
    qtbot.waitUntil(aligned)
