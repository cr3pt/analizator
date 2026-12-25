"""DFIR-30: equal times do not scramble or collapse source records on reopen."""
from contextlib import closing

import pytest

from analizator.case_index import Results
from analizator.commands import Case
from analizator.contracts import Artifact, FileEntry
from analizator.gui.casedata import CaseView
from analizator.gui.incident import super_timeline
from analizator.gui.relations import cached_correlate, correlate
from analizator.timeline import build, to_json

NS = 1766620800000000000
PATH = "/same.evtx"
GUID = "{00000000-0000-0000-0000-000000000001}"


@pytest.fixture
def case_dir(tmp_path):
    directory = tmp_path / "order.noindex"
    with closing(Case(str(directory), "test", allow_indexing=False)) as case:
        for host, eid in (("Zulu", 1), ("Zulu", 5), ("Alpha", 1), ("Alpha", 5)):
            case.db.add_artifact(Artifact("windows.evtx", "evtx_event", PATH, NS, {
                "event_id": eid, "computer": host, "fields": {"ProcessGuid": GUID}, "severity": "info",
            }))
        dest = directory / "exports" / "timeline-synthetic.json"
        dest.parent.mkdir()
        with dest.open("w", encoding="utf-8") as handle:
            to_json(build([FileEntry(PATH, 8, "file", 0, mtime_ns=NS),
                           FileEntry(PATH, 9, "file", 0, atime_ns=NS)], []), handle)
    return directory


def test_equal_timestamps_have_order_independent_of_reader_delivery(case_dir):
    case = CaseView(str(case_dir))
    rows = case.artifacts()
    assert [g["scope"] for g in correlate(rows)] == ["alpha", "zulu"]
    assert correlate(list(reversed(rows))) == correlate(rows)
    expected_ids = [r["id"] for r in rows]
    ordered, excluded = super_timeline([], reversed(rows))
    assert excluded == 0 and [r["id"] for r in ordered] == expected_ids

    files = [FileEntry(PATH, 8, "file", 0, mtime_ns=NS), FileEntry(PATH, 9, "file", 0, atime_ns=NS)]
    arts = [Artifact("windows.evtx", "evtx_event", PATH, NS, {"record_id": i}) for i in (1, 2)]
    events = build(files, arts)
    assert len(events) == 4 and build(reversed(files), reversed(arts)) == events

    # Legacy exports may have disk rows in either order; use visible MACB flags as a tie-breaker.
    disk = [{"source": "fs", "kind": "macb", "ts_ns": NS, "path": PATH, "macb": event.macb}
            for event in events if event.source == "fs"]
    assert super_timeline(disk, rows) == super_timeline(reversed(disk), rows)


def test_main_window_reopens_with_same_timeline_and_cached_relations(case_dir, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    q = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui.app import MainWindow

    app = q.QApplication.instance() or q.QApplication([])

    def view():
        win = MainWindow(case=str(case_dir))
        try:
            win.tabs.setCurrentWidget(win.ct.relations)
            app.processEvents()
            groups = win.ct.relations.groups.all_rows
            assert [g["scope"] for g in groups] == ["alpha", "zulu"]
            assert [win.ct.relations.members.all_rows[i]["id"] for i in range(2)] == [3, 4]
            win.ct.relations.members.view.selectRow(1)
            win.ct.relations.jump.click()
            assert win.ct.timeline.selected()["id"] == 4
            timeline = win.ct.timeline.all_rows
            assert [r["id"] for r in timeline if "id" in r] == [1, 2, 3, 4]
            assert [r["macb"] for r in timeline if r["source"] == "fs"] == [".A..", "M..."]
            return groups, timeline
        finally:
            win.close()

    original = view()
    assert Results(case_dir).get("case", "relations") is not None
    # The cache hits on the second open and still resolves the persisted member IDs.
    assert view() == original
    assert cached_correlate(CaseView(str(case_dir)).artifacts(), case_dir) == original[0]
