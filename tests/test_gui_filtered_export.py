"""Export via the actual MainWindow toolbar from a known case."""
import json
import os
from contextlib import closing
from pathlib import Path

import pytest

pytest.importorskip("PySide6")
os.environ.setdefault("QT_QPA_PLATFORM", "offscreen")

from PySide6.QtWidgets import QApplication, QPushButton

from analizator.commands import Case
from analizator.contracts import Artifact
from analizator.gui import case_tabs
from analizator.gui.app import MainWindow
from analizator.gui.i18n import tr
from analizator.timeutil import parse_rfc3339_ns, to_iso


@pytest.fixture
def window(tmp_path):
    app = QApplication.instance() or QApplication([])
    directory = tmp_path / "synthetic.noindex"
    with closing(Case(str(directory), "examiner", allow_indexing=False)) as case:
        for i, (date, severity) in enumerate((
            ("2026-01-03T11:00:00.123456789Z", "info"),
            ("2026-01-03T11:00:00.000000000Z", "high"),
            ("2026-01-02T23:59:59.999999999Z", "high"),
            ("2026-01-03T11:00:01.000000000Z", "high"),
            (None, "high"),
        )):
            case.db.add_artifact(Artifact("offline", "synthetic", f"/host-private-{i}", date and parse_rfc3339_ns(date),
                                          {"severity": severity, "raw_only": f"RAW-{i}"}))
    win = MainWindow()
    win.tz = "Europe/Warsaw"
    try:
        assert win.open_case(str(directory))
        app.processEvents()
        yield win, directory
    finally:
        win.close()


@pytest.mark.parametrize("view", ["artifacts", "timeline"])
def test_export_scopes_visible_rows_and_actual_filters(window, monkeypatch, view):
    win, directory = window
    table = win.artifacts if view == "artifacts" else win.ct.timeline
    win.ct.dates.set_values("any", "between", "03.01.2026 12:00:00", "03.01.2026 12:00:00")
    assert win.ct.dates.apply()
    # User subsequently enters a different date but never applies it.
    win.ct.dates.set_values("modified", "before", "02.01.2026")
    # Text debounce won't finish until the Qt event loop gets control.
    table.filter.setText("  SyNtHETIC ")
    table.set_column_filter("severity", frozenset({"high"}))
    table.sort_column("time", descending=True)
    table.filter.setText(" OffLine ")  # it is allowed to match an undisplayed column
    out = directory / "filtered.json"
    monkeypatch.setattr(case_tabs, "pick_save", lambda *_: str(out))
    button = next(b for b in table.findChildren(QPushButton) if b.text() == tr("Export table view…"))
    button.click()
    raw = out.read_text()
    doc = json.loads(raw)
    assert doc["schema_version"] == 1 and doc["scope"] == "table_view" and doc["view"] == view
    assert doc["display_timezone"] == "Europe/Warsaw" and doc["row_count"] == 1
    assert doc["filters"]["text_contains_case_insensitive"] == "offline"
    assert doc["filters"]["columns_allowed_values"] == {"severity": ["high"]}
    assert doc["filters"]["date"] == {
        "field": "any", "operator": "between", "undated_excluded": True,
        "basis": "artifact_timestamp" if view == "artifacts" else "timeline_timestamp_and_macb",
        "start_inclusive_utc": "2026-01-03T11:00:00.000000000Z",
        "end_inclusive_utc": "2026-01-03T11:00:00.999999999Z",
    }
    assert doc["sort"] == {"column": "time", "descending": True}
    assert doc["observed_time_range"] == {
        "first_utc": to_iso(table.model.rows[0]["ts_ns"]), "last_utc": to_iso(table.model.rows[0]["ts_ns"]),
        "undated_rows": 0,
    }
    assert doc["rows"][0]["severity"] == "high"
    assert "path" not in doc["columns"] and "detail" not in doc["columns"]
    assert "host-private" not in raw and "RAW-" not in raw and str(directory) not in raw
    assert "id" not in doc["rows"][0]  # secondary columns stay omitted when hidden
    assert doc["sources"].get("disk_events") == ("not_selected" if view == "timeline" else None)


def test_empty_view_and_no_overwrite(window, monkeypatch):
    win, directory = window
    view = win.ct.timeline
    view.set_column_filter("severity", frozenset())
    path = directory / "empty.json"
    assert win.ct.export_table_view("timeline", str(path)) == 0
    data = json.loads(path.read_text())
    assert data["scope"] == "table_view" and data["rows"] == [] and data["row_count"] == 0
    assert data["filters"]["columns_allowed_values"] == {"severity": []}
    assert data["observed_time_range"] == {"first_utc": None, "last_utc": None, "undated_rows": 0}
    errors = []
    monkeypatch.setattr(case_tabs, "message", lambda *args: errors.append(args[-1]))
    assert win.ct.export_table_view("timeline", str(path)) == 1
    assert errors and json.loads(path.read_text()) == data


def test_full_report_dialog_says_filters_are_ignored(window, monkeypatch):
    win, directory = window
    win.artifacts.filter.setText("no match")
    calls = []
    monkeypatch.setattr(case_tabs, "pick_save", lambda _win, title, _formats: calls.append(title))
    assert win.ct.export_report() == 1
    assert calls == [tr("Full case report (ignores table filters)")]
    assert not list(Path(directory).glob("*.html"))


def test_timeline_source_scope_and_macb_filter(window):
    win, directory = window
    disk = directory / "timeline-test.json"
    begin = parse_rfc3339_ns("2026-01-03T11:00:00.000000000Z")
    disk.write_text(json.dumps([
        {"source": "fs", "kind": "macb", "macb": event, "ts_ns": begin, "path": f"/{event}"}
        for event in ("M...", "...B")
    ]))
    win.ct.timeline_file = str(disk)
    win.ct._events()
    win.ct.dates.set_values("modified", "between", "03.01.2026 12:00:00", "03.01.2026 12:00:01")
    assert win.ct.dates.apply()
    out = directory / "disk-view.json"
    assert win.ct.export_table_view("timeline", str(out)) == 0
    data = json.loads(out.read_text())
    assert data["sources"]["disk_events"] == "loaded"
    assert data["filters"]["date"]["field"] == "modified"
    assert data["row_count"] == 1 and data["rows"][0]["macb"] == "M..."
