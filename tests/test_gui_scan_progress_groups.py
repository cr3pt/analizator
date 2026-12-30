"""Grouping affects only the rendered scan checklist."""
import pytest

pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
from PySide6.QtCore import Qt

from analizator.gui.i18n import tr
from analizator.gui.scan_progress import ScanProgressWindow
from analizator.gui import i18n


def test_scan_progress_groups_phases_without_counting_headers(qapp):
    window = ScanProgressWindow(None)
    try:
        rows = (("open_source", "done"), ("browsers", "pending"), ("macho_unrecognized", "active"),
                ("mail", "done"), ("macho_recognized", "pending"), ("evtx", "done"))
        window._show_checklist(rows, {"macho_unrecognized": 12}, {"macho_unrecognized"},
                              {"macho_unrecognized": (106, 20, True)},
                              durations={"macho_unrecognized": "0:21"}, failed=False)
        items = [window.checklist.item(i) for i in range(window.checklist.count())]
        headers = [item for item in items if item.font().bold()]
        assert [item.text() for item in headers] == [
            tr("Stage I – image analysis"), tr("Stage II – files absent from NSRL"),
            tr("Stage III – files known to NSRL")]
        assert all(not item.flags() & Qt.ItemFlag.ItemIsSelectable for item in headers)
        assert window.checklist.count() == len(rows) + len(headers)
        assert window.checklist_title.text() == tr("Completed tasks: {} / {}").format(3, 6)
        by_text = [item.text() for item in items]
        browser = next(i for i, text in enumerate(by_text) if "browsers" in text)
        assert "mail" in by_text[browser + 2]
        assert "EVTX" in by_text[browser + 3]
        assert "macho" in by_text[-1] and "macho" in by_text[browser + 1]
        running = next(text for text in by_text if text.startswith("▶"))
        assert "0:21" in running
        assert tr("pool: up to {} processes").format(12) in running
        assert tr("Entries visited: {} · candidates: {}").format(106, 20) in running
        assert tr("waiting for space in the results queue") in running
        assert [name for name, _ in rows] == [
            "open_source", "browsers", "macho_unrecognized", "mail", "macho_recognized", "evtx"]
        # Replanning without NSRL cannot leave a stale group header.
        window._show_checklist((("hashes", "done"), ("finalize", "done")), {}, set(), {}, failed=False)
        assert window.checklist.count() == 2
        assert all(not window.checklist.item(i).font().bold() for i in range(2))
    finally:
        window.close()


def test_polish_progress_by_stage(qapp, monkeypatch):
    monkeypatch.setattr(i18n, "_current", "pl")
    window = ScanProgressWindow(None)
    try:
        names = ("open_source", "hashes", "signatures", "ransomware", "evtx_unrecognized",
                 "mft", "clamav_unrecognized", "evtx_recognized", "clamav_recognized", "evtx_rules", "finalize")
        rows = tuple((name, "done" if i == 0 else "pending") for i, name in enumerate(names))
        window._show_checklist(rows, {}, set(), {}, failed=False, fused=True)
        items = [window.checklist.item(i) for i in range(window.checklist.count())]
        assert [item.text().split(" – ")[0] for item in items if item.font().bold()] == [
            "ETAP I", "ETAP II", "ETAP III", "Zakończenie skanu"]
        assert all("ETAP" not in item.text() for item in items if not item.font().bold())
        assert "MFT" in items[7].text() and "EVTX" in items[10].text()
        assert "Zapis wyniku skanu" in items[-1].text()
        assert window.checklist_title.text() == "Ukończone zadania: 1 / 11"
        resumed = tuple((name, "active" if name == "evtx_recognized" else state) for name, state in rows)
        window._show_checklist(resumed, {}, set(), {}, failed=False, fused=True)
        assert items[10].text().startswith("▶") and items[6].text().startswith("○")
        window._show_checklist((("deep_formats", "active"), ("finalize", "pending")), {}, set(), {}, failed=False)
        assert window.checklist.item(0).text() == "ETAP IV – DEEP SEARCH"
    finally:
        window.close()
