"""Structured forensic cell inspector, including lossless clipboard fallback."""
import json
import os

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication

from analizator.gui.cell_dialog import MAX_NODES, MAX_VIEW, CellDialog, structured
from analizator.gui.i18n import language, set_language, tr
from analizator.gui.tables import FilterTable

COLUMNS = [("module", "Module"), ("detail", "Detail")]


@pytest.fixture(scope="module")
def qapp():
    return QApplication.instance() or QApplication([])


@pytest.mark.parametrize(("lang", "tab", "field"), [
    ("en", "Structured fields", "Computer"),
    ("pl", "Pola rekordu", "Komputer"),
])
def test_json_inspector_defaults_to_fields_and_copies_original(qapp, lang, tab, field):
    previous = language()
    set_language(lang)
    source = ' { "computer": "HOST-01", "fields": {"cmd":"abc\\u202e<img src=http://example.invalid>"}} '
    table = FilterTable(COLUMNS)
    table.set_rows([{"id": 16, "module": "windows.evtx", "detail": source}])
    try:
        assert not table.detail_button.isEnabled()
        table.view.selectRow(0)
        table.detail_button.click()
        dialog = table.findChild(CellDialog)
        assert dialog.fields is not None and dialog.tabs.currentWidget() is dialog.fields
        assert dialog.tabs.tabText(0) == tab
        assert dialog.fields.tree.topLevelItem(0).text(0) == field
        nested = dialog.fields.tree.topLevelItem(1).child(0)
        dialog.fields.tree.setCurrentItem(nested)
        assert dialog.copy() == r"abc\u202e<img src=http://example.invalid>"
        assert "‮" not in dialog.fields.value.toPlainText()
        assert qapp.clipboard().text() == dialog.copy()
        assert dialog.copy_original() == qapp.clipboard().text() == source
        dialog.tabs.setCurrentWidget(dialog.row_view)
        assert tr("Module") + ":\nwindows.evtx" in dialog.row_view.toPlainText()
        table.set_rows([])
        assert not table.detail_button.isEnabled()
    finally:
        table.close()
        set_language(previous)


def test_refuse_ambiguous_shape_and_bound_the_preview_not_the_original(qapp):
    assert structured('{"x":1,"x":2}') is None
    deep = CellDialog({"detail": "[" * 100 + "]" * 100}, "detail", COLUMNS)
    try:
        assert deep.fields is not None and deep.fields.limited and deep.note.text()
    finally:
        deep.close()
    source = json.dumps(list(range(MAX_NODES + 20)))
    dlg = CellDialog({"detail": source}, "detail", COLUMNS)
    try:
        assert dlg.fields is not None and dlg.fields.limited and dlg.note.text()
        assert dlg.fields.tree.topLevelItemCount() == MAX_NODES
        assert dlg.copy_original() == source
    finally:
        dlg.close()

    source = "[" + " " * MAX_VIEW + "42]"
    dlg = CellDialog({"detail": source}, "detail", COLUMNS)
    try:
        assert dlg.fields is None and not dlg.cell_view.toPlainText().endswith("42]")
        assert dlg.copy_original() == qapp.clipboard().text() == source
    finally:
        dlg.close()


def test_compact_table_preserves_full_timestamp_and_json_for_filter_and_copy(qapp):
    from PySide6.QtCore import Qt

    from analizator.gui.tables import RAW_CELL, FilterTable

    table = FilterTable([("time", "Time"), ("detail", "Detail"), ("id", "ID")])
    table.compact(("id",))
    raw = '{"computer":"LAB", "id": 42}'
    timestamp = "2026-01-01T04:05:06.123456700+01:00"
    try:
        table.set_rows([{"id": 42, "time": timestamp, "detail": raw, "summary": "Logon · LAB"}])
        model = table.model
        assert table.view.isColumnHidden(2)
        assert model.index(0, 0).data() == "2026-01-01 04:05:06"
        assert model.index(0, 0).data(Qt.ItemDataRole.ToolTipRole) == timestamp
        assert model.index(0, 1).data() == "Logon · LAB"
        assert model.index(0, 1).data(RAW_CELL) == raw
        table.view.setCurrentIndex(model.index(0, 1))
        table.copy_cell()
        assert qapp.clipboard().text() == raw
        table.filter.setText('"computer"')
        table.apply()
        assert model.rowCount() == 1
        table.more_columns.setChecked(True)
        assert not table.view.isColumnHidden(2)
        table.set_column_filter("id", frozenset({"42"}))
        table.more_columns.setChecked(False)
        assert not table.view.isColumnHidden(2)  # do not hide an active filter
    finally:
        table.close()
