"""Grouping affects only the rendered scan checklist."""
import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import Qt

from analizator.gui.i18n import tr
from analizator.gui.scan_progress import ScanProgressWindow
from analizator.scan_scope import GROUP_LABELS


def test_scan_progress_groups_phases_without_counting_headers(qapp):
    window = ScanProgressWindow(None)
    try:
        # Keep the application entries non-adjacent in the actual scan plan.
        rows = (("open_source", "done"), ("browsers", "pending"), ("macho_unrecognized", "active"),
                ("mail", "done"), ("macho_recognized", "pending"), ("evtx", "done"))
        window._show_checklist(rows, {"macho_unrecognized": 12}, {"macho_unrecognized"},
                              {"macho_unrecognized": (106, 20, True)},
                              durations={"macho_unrecognized": "0:21"}, failed=False)
        items = [window.checklist.item(i) for i in range(window.checklist.count())]
        headers = [item for item in items if item.font().bold()]
        assert {item.text() for item in headers} == {
            tr(GROUP_LABELS[key]) for key in ("common", "apps", "macos", "windows")}
        assert all(not item.flags() & Qt.ItemFlag.ItemIsSelectable for item in headers)
        assert window.checklist.count() == len(rows) + len(headers)
        assert window.checklist_title.text() == tr("Completed stages: {} / {}").format(3, 6)
        by_text = [item.text() for item in items]
        browser = next(i for i, text in enumerate(by_text) if "browsers" in text)
        assert "mail" in by_text[browser + 1]
        running = next(text for text in by_text if text.startswith("▶"))
        assert "0:21" in running
        assert tr("pool: up to {} processes").format(12) in running
        assert tr("Entries visited: {} · candidates: {}").format(106, 20) in running
        assert tr("waiting for space in the results queue") in running
        assert [name for name, _ in rows] == [
            "open_source", "browsers", "macho_unrecognized", "mail", "macho_recognized", "evtx"]
        # Replanning with the same number of real rows cannot leave a stale group header.
        window._show_checklist((("hashes", "done"), ("finalize", "done")), {}, set(), {}, failed=False)
        assert window.checklist.count() == 2
        assert all(not window.checklist.item(i).font().bold() for i in range(2))
    finally:
        window.close()
