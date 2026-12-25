"""DFIR-27: actual case rows and the Logons user entry point expose observed coverage."""
import hashlib
from contextlib import closing
from pathlib import Path
from types import SimpleNamespace

import pytest

from analizator.commands import Case
from analizator.contracts import Artifact, ImageInfo
from analizator.gui.casedata import CaseView
from analizator.gui.evtx_coverage import coverage
from analizator.timeutil import to_iso

BASE = 1766620800000000000
LOG = "/Windows/System32/winevt/Logs/Security.evtx"


@pytest.fixture
def saved(tmp_path):
    directory = tmp_path / "coverage.noindex"
    with closing(Case(str(directory), "test", allow_indexing=False)) as case:
        a, b, c = [case.db.add_evidence(ImageInfo(f"/fixtures/{d}.E01", 100, "e01")) for d in "abc"]

        def add(source, ident, ns, *, inode=21, channel="Security", recovered=False, wrong=False):
            part, vol, snap = 9, 0, None
            if source == "3":
                vol, snap = 1, "known snapshot"
            origin = {"evidence_id": ident, "partition": part, "volume": vol, "snapshot": snap}
            if ident == a or wrong:
                origin["path_key"] = hashlib.sha256(b"/fixtures/a.E01").hexdigest()
            else:
                origin["path_key"] = hashlib.sha256(b"/fixtures/b.E01").hexdigest()
            data = {"computer": "SAME-HOST", "source_inode": inode, "channel": channel, "recovered": recovered}
            if source:
                data.update(scan_source=source * 64, scan_origin=origin)
            return case.db.add_artifact(Artifact("windows.evtx", "evtx_event", LOG, ns, data))

        add("1", a, BASE)
        add("1", a, BASE + 300)
        add("1", a, None)
        add("1", a, BASE - 100, recovered=True)
        add("2", b, BASE + 200)
        add("2", b, BASE + 250, inode=22)
        add("2", b, None, channel="")
        add("3", a, BASE + 700)
        add("4", c, BASE + 800, wrong=True)
        add("", None, BASE - 200)
        case.db.add_artifact(Artifact("import.chainsaw", "evtx_event", LOG, BASE + 1000, {}))
        case.audit.append("test", "scan_done", "synthetic inputs")
    return CaseView(str(directory)), (a, b, c)


def test_separates_same_host_file_scans_and_record_kinds(saved):
    case, (a, b, c) = saved
    rows, missing = coverage(case.artifacts(), case.evidence())
    assert missing == [c]  # hash of the registered path must agree with the recorded link.
    assert sum(row["count"] for row in rows) == 10  # excludes imported detections.
    active = next(r for r in rows if r["scan"] == "1" * 64 and r["status"] == "Active EVTX record")
    assert active["evidence"].startswith(f"#{a} ")
    assert active["count"] == 3 and active["no_time"] == 1
    assert (active["first"], active["last"]) == (to_iso(BASE), to_iso(BASE + 300))
    recovered = next(r for r in rows if r["status"] == "Recovered EVTX record")
    assert recovered["first"] == to_iso(BASE - 100)
    separately = [r for r in rows if r["scan"] == "2" * 64]
    assert len(separately) == 3 and {r["inode"] for r in separately} == {"21", "22"}
    assert all(r["evidence"].startswith(f"#{b} ") for r in separately)
    assert any(r["channel"] == "Not recorded" and r["first"] == "—" for r in separately)
    assert any("known snapshot" in r["view"] for r in rows if r["scan"] == "3" * 64)
    legacy = next(r for r in rows if r["scan"] == "Unattributed records")
    assert legacy["first"] == legacy["last"] == "—"
    assert coverage(reversed(case.artifacts()), case.evidence()) == (rows, missing)


def test_lossy_display_text_does_not_merge_two_channel_identities(saved):
    case, _ = saved
    record = case.artifacts()[0]
    first = {**record, "_evtx_channel": "Channel\tName"}
    second = {**record, "_evtx_channel": "Channel" + chr(92) + "u0009Name"}
    rows, _ = coverage([first, second], case.evidence())
    assert len(rows) == 2 and rows[0]["channel"] == rows[1]["channel"]


def test_logons_coverage_button_ignores_timeline_filter_and_does_not_write(saved, monkeypatch):
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui.logon_view import Logons
    from analizator.gui.tables import FilterTable

    app = widgets.QApplication.instance() or widgets.QApplication([])
    case, (_, _, absent) = saved
    filenames = [Path(case.dir) / name for name in ("case.db", "audit.jsonl")]
    before = [p.read_bytes() for p in filenames]
    win = SimpleNamespace(case=case, artifacts=SimpleNamespace(
        predicate=lambda row: False, all_rows=case.artifacts()))
    tab = Logons(win)
    opened = []

    def inspect(dialog):
        rows = dialog.findChild(FilterTable).all_rows
        opened.append(rows)
        parts = [label.text() for label in dialog.findChildren(widgets.QLabel)]
        assert any("not establish log completeness" in label for label in parts)
        assert any(f"#{absent}" in label and "without linked EVTX" in label for label in parts)
        return 0

    monkeypatch.setattr(widgets.QDialog, "exec", inspect)
    try:
        tab.coverage_btn.click()
        app.processEvents()
        assert len(opened) == 1 and sum(row["count"] for row in opened[0]) == 10
        assert [p.read_bytes() for p in filenames] == before
    finally:
        tab.close()
