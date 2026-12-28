from contextlib import closing

import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication, QMenu

from analizator.commands import Case
from analizator.contracts.types import Artifact
from analizator.gui.app import MainWindow
from analizator.gui.i18n import tr
from analizator.timeutil import NS, parse_rfc3339_ns

ANCHOR = parse_rfc3339_ns("2026-10-25T02:30:00.123456789+01:00")  # second occurrence of 02:30 in Warsaw
assert ANCHOR is not None
ACTION = "Narrow time to this file"


def _open_menu(win, table, path, key, *, trigger=False):
    col = next(i for i, (name, _) in enumerate(table.model.columns) if name == key)
    row = next(i for i, item in enumerate(table.model.rows) if item["path"] == path)
    index = table.model.index(row, col)
    table.view.scrollTo(index)
    found = []

    def inspect():
        menu = QApplication.activePopupWidget()
        assert isinstance(menu, QMenu)
        action = next((a for a in menu.actions() if a.text() == tr(ACTION)), None)
        found.append(action is not None and action.isEnabled())
        menu.close()
        if trigger and action is not None:
            action.trigger()

    QTimer.singleShot(0, inspect)
    win.finding_menus.menu(table, table.view.visualRect(index).center())
    return found == [True]


@pytest.mark.parametrize("section", ["artifacts", "alerts", "file_types"])
def test_narrow_time_from_time_cell_preserves_filters_and_independent_bounds(qtbot, tmp_path, section):
    directory = str(tmp_path / "clock.noindex")
    with closing(Case(directory, "analyst", False)) as case:
        for path, stamp in (("/center.bin", ANCHOR), ("/before.bin", ANCHOR - 5 * NS),
                            ("/after.bin", ANCHOR + 5 * NS), ("/one-ns-before.bin", ANCHOR - 5 * NS - 1),
                            ("/one-ns-after.bin", ANCHOR + 5 * NS + 1), ("/no-time.bin", None),
                            ("/unrelated.txt", ANCHOR)):
            case.db.add_artifact(Artifact("detect.signature", "extension_mismatch", path, stamp,
                                          {"severity": "medium", "extension": "bin", "detected": "pe"}))
        case.db.add_artifact(Artifact("detect.signature", "extension_mismatch", "/ambiguous.bin", ANCHOR,
                                      {"severity": "medium", "source_time": "2026-10-25T02:30:00"}))
    win = MainWindow()
    qtbot.addWidget(win)
    assert win.open_case(directory, load_evidence=False)
    assert win.ct.set_tz("Europe/Warsaw")
    win.resize(1450, 850)
    win.central.setCurrentWidget(win.tabs)
    win.show()
    table = win.artifacts if section == "artifacts" else getattr(win.ct, section)
    win.tabs.setCurrentWidget(table)

    assert not _open_menu(win, table, "/center.bin", "path")
    assert not _open_menu(win, table, "/no-time.bin", "time")
    assert not _open_menu(win, table, "/ambiguous.bin", "time")

    table.filter.setText(".bin")
    table.set_column_filter("path", frozenset(row["path"] for row in table.all_rows))
    assert _open_menu(win, table, "/center.bin", "time", trigger=True)
    dates = win.ct.dates
    assert (dates.rule().start, dates.rule().stop) == (ANCHOR - 5 * NS, ANCHOR + 5 * NS)
    assert dates.first.text().endswith("Z") and dates.second.text().endswith("Z")
    assert {row["path"] for row in table.model.rows} == {"/before.bin", "/center.bin", "/after.bin"}
    assert table.filter.text() == ".bin"
    assert table.model.filters.active("path")
    bar = next(bar for bar in win.ct.time_bars if bar.parent() is table)
    assert bar.isVisible()
    assert (bar.before.value(), bar.after.value()) == (5, 5)
    assert bar.before.singleStep() == bar.after.singleStep() == 1

    bar.before.stepUp()
    assert (dates.rule().start, dates.rule().stop) == (ANCHOR - 6 * NS, ANCHOR + 5 * NS)
    assert "/one-ns-before.bin" in {row["path"] for row in table.model.rows}
    assert "/one-ns-after.bin" not in {row["path"] for row in table.model.rows}
    bar.after.stepDown()
    assert (dates.rule().start, dates.rule().stop) == (ANCHOR - 6 * NS, ANCHOR + 4 * NS)
    assert "/after.bin" not in {row["path"] for row in table.model.rows}

    assert win.ct.set_tz("UTC")
    assert (dates.rule().start, dates.rule().stop) == (ANCHOR - 6 * NS, ANCHOR + 4 * NS)
    for controls in win.ct.time_bars:
        assert (controls.before.value(), controls.after.value()) == (6, 4)
    win.ct.clear_time_window()
    assert dates.rule() is None and not bar.isVisible()
    assert table.filter.text() == ".bin" and table.model.filters.active("path")
    assert {row["path"] for row in table.model.rows} >= {"/no-time.bin", "/one-ns-after.bin"}
