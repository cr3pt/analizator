import io
import json

from analizator.contracts.types import Artifact, FileEntry
from analizator.timeline import build, from_entries, to_csv, to_json

S = 10**9


def test_macb_merge_same_timestamp():
    e = FileEntry("/a", 1, "file", 0, mtime_ns=1 * S, ctime_ns=1 * S, btime_ns=1 * S, atime_ns=2 * S)
    ev = sorted(from_entries([e]), key=lambda x: x.ts_ns)
    assert [(x.ts_ns, x.macb) for x in ev] == [(1 * S, "M.CB"), (2 * S, ".A..")]


def test_none_timestamps_skipped():
    assert from_entries([FileEntry("/a", 1, "file", 0)]) == []


def test_build_sorted_and_includes_artifacts():
    e = FileEntry("/b", 1, "file", 0, mtime_ns=5 * S)
    a = Artifact("plist", "launchagent", "/a", 3 * S, {"label": "x"})
    skipped = Artifact("m", "k", "/c", None)
    ev = build([e], [a, skipped])
    assert [x.source for x in ev] == ["plist", "fs"]
    assert json.loads(ev[0].detail) == {"label": "x"}


def test_csv_neutralizes_formula_injection():
    e = FileEntry("=cmd|' /C calc'!A0", 1, "file", 0, mtime_ns=S)
    buf = io.StringIO()
    to_csv(build([e], []), buf)
    lines = buf.getvalue().splitlines()
    assert lines[0] == (
        "timestamp,macb,source,kind,path,detail,timestamp_utc,source_time,source_time_utc,source_zone_status,"
        "timestamp_basis,timestamp_precision_ns,source_precision_ns,evtx_record_status"
    )
    assert "'=cmd" in lines[1] and ",=cmd" not in lines[1]


def test_json_export_has_timestamp_with_tz():
    e = FileEntry("/a", 1, "file", 0, mtime_ns=0)
    buf = io.StringIO()
    to_json(build([e], []), buf, tz="Europe/Warsaw")
    rows = json.loads(buf.getvalue())
    assert rows[0]["timestamp"] == "1970-01-01T01:00:00.000000000+01:00"
    assert rows[0]["macb"] == "M..."


def test_real_unix_epoch_is_not_confused_with_missing_time():
    blank = Artifact("linux.syslog", "syslog_entry", "classic.log", None, {
        "source_time": "Jan  1 00:00:00", "source_precision_ns": 10**9,
    })
    epoch = Artifact("windows.evtx", "evtx_event", "epoch.evtx", 0, {"timestamp_basis": "evtx_record_header"})
    entry, = build([], [blank, epoch])
    output = io.StringIO()
    to_json([entry], output)
    row, = json.loads(output.getvalue())
    assert row["timestamp_utc"] == "1970-01-01T00:00:00.000000000Z"
    assert row["timestamp_precision_ns"] == 100
    assert row["timestamp_basis"] == "evtx_record_header"
    assert row["source_precision_ns"] is None


def test_evtx_time_created_basis_uses_typed_filetime():
    from analizator.artifacts.evtx_binxml import FileTime, Node
    from analizator.artifacts.evtx_file import to_event

    system_time = Node("TimeCreated", attrs={"SystemTime": FileTime(100)})
    evt = to_event(Node("Event", children=[Node("System", children=[system_time])]))
    assert evt is not None and evt["time_ns"] == 100 and evt["timestamp_basis"] == "evtx_time_created"


def test_whole_row_details_show_unknown_base_and_explicit_source_resolution(tmp_path, monkeypatch):
    import pytest

    from analizator.casedb import CaseDB
    from analizator.gui.casedata import CaseView
    from analizator.gui.i18n import language, set_language

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui.cell_dialog import CellDialog

    app = widgets.QApplication.instance() or widgets.QApplication([])
    db = CaseDB(str(tmp_path / "case.db"))
    try:
        db.add_artifact(Artifact("linux.syslog", "syslog_entry", "/var/log/syslog", None, {
            "source_time": "Jan  1 00:00:00", "source_precision_ns": 10**9,
        }))
    finally:
        db.close()

    saved_language = language()
    set_language("pl")
    try:
        row, = CaseView(str(tmp_path)).artifacts("Europe/Warsaw")
        dialog = CellDialog(row, "detail", [("detail", "Detail")])
        assert row["time"] == ""
        plain = dialog.row_view.toPlainText()
        assert "Podstawa daty:\nBrak ustalonego czasu zdarzenia" in plain
        assert "Rozdzielczość zapisu czasu źródłowego:\n1 s" in plain
        assert "Rozdzielczość zapisu czasu zdarzenia:\nBrak zapisu" in plain
        dialog.close()
        app.processEvents()
    finally:
        set_language(saved_language)
