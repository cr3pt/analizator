
from analizator import timeline_index as idx
from analizator.casedb import CaseDB
from analizator.contracts.types import Artifact, FileEntry
from analizator.file_scan_history import Record, begin, finish, write
from analizator.scan_resume import Checkpoint

SOURCE = "1" * 64
ORIGIN = dict(evidence_id=1, path_key="2"*64, partition=9, volume=0, shadow=None, snapshot=None)


def setup(db, run="run", source=SOURCE):
    begin(db, run_id=run, source_id=source, job_key="disk", detectors=["hashes"], origin=ORIGIN)
    return idx.sid(db, source)


def event(code, ns, **fields):
    return Artifact("windows.evtx", "evtx_event", "/Sysmon.evtx", ns,
                    dict(event_id=code, fields=fields, provider="Microsoft-Windows-Sysmon",
                         channel="Microsoft-Windows-Sysmon/Operational", computer="pc",
                         scan_source=SOURCE, scan_origin=ORIGIN))


def test_checkpoint_rollback_resume_and_sources():
    case = CaseDB(":memory:")
    db = case._db
    source = setup(db)
    record = Record(FileEntry("/x", 4, "file", 100, True, 20, 10, 20, 3))
    db.commit()
    write(db, "run", [record])
    db.rollback()
    assert not idx.page(db, idx.Query(source))[0]
    with db:
        write(db, "run", [record])
        finish(db, "run", "cancelled")
        assert idx.sources(db)[0]["status"] == "cancelled"
        setup(db, "resume")
        write(db, "resume", [record])
        other = setup(db, "other", "a" * 64)
        write(db, "other", [record])
    for scope in (source, other):
        assert [r["macb"] for r in idx.page(db, idx.Query(scope))[0]] == ["...B", ".A..", "M.C."]
    case.close()


def test_detector_publishing_and_links():
    case = CaseDB(":memory:")
    db = case._db
    job = Checkpoint(db, "disk")
    job.identify_disk_findings(SOURCE)
    sid = setup(db)
    guid = "11111111-2222-3333-4444-555555555555"
    for art in (event(1, 10, Image="C:/app.exe", ProcessGuid=guid, User="Alice"),
                event(11, 12, Image="C:/app.exe", TargetFilename=r"C:\Temp\file.cmd", ProcessGuid=guid),
                event(22, 14, QueryName="example.invalid", ProcessGuid=guid),
                event(2, 20, TargetFilename="C:/Temp/file.cmd"),
                Artifact("browser", "browser_download", "/History", 3, {"scan_source": SOURCE,
                         "target_path": "C:/app.exe", "urls": ["https://example.invalid/"]})):
        job.stage(art)
    assert idx.page(db, idx.Query(sid))[0] == []
    job.publish()
    def query(mode, value="", anchor=0):
        return idx.page(db, idx.Query(sid, mode=mode, value=value, anchor=anchor))[0]
    writer, = query("writer", "/temp/file.cmd")
    assert [r["ns"] for r in query("process", anchor=writer["eid"])] == [10, 12, 14]
    assert [r["ns"] for r in query("network", anchor=writer["eid"])] == [14]
    assert query("warnings")[0]["ns"] == 20
    assert query("download", "/app.exe")[0]["ns"] == 3
    assert query("file", "/other/file.cmd") == []
    db.execute("DELETE FROM artifacts WHERE id=?", (writer["aid"],))
    assert not query("writer", "/temp/file.cmd")
    case.close()


def test_pages_same_nanosecond_and_reverse():
    case = CaseDB(":memory:")
    db = case._db
    sid = setup(db)
    write(db, "run", (Record(FileEntry(f"/x{i}", i, "file", 7, mtime_ns=10)) for i in range(idx.PAGE+2)))
    q = idx.Query(sid)
    rows, more = idx.page(db, q)
    assert more and len(rows) == idx.PAGE
    tail, more = idx.page(db, idx.Query(sid, cursor=(10, rows[-1]["eid"])))
    assert not more and len(tail) == 2 and tail[0]["eid"] > rows[-1]["eid"]
    assert idx.page(db, idx.Query(sid, reverse=True))[0][0] == tail[-1]
    assert idx.histogram(db, q) == [(10, 10, idx.PAGE+2)]
    case.close()

def test_evtx_gap_time_and_ntfs_rename():
    case = CaseDB(":memory:")
    db = case._db
    source = setup(db)
    for n, ns in ((1, 2000000000), (3, 1)):
        art = event(1, ns)
        art.data["record_id"] = n
        case.add_artifact(art)
    for n, path in enumerate(("/a.txt", "/b.txt")):
        case.add_artifact(Artifact("ntfs.usn", "usn_record", path, 12+n,
            dict(file_record=2, file_sequence=3, scan_source=SOURCE, reasons=["rename_old_name" if not n else "rename_new_name"])))
    idx.project(db, SOURCE, 0)
    assert len(idx.page(db, idx.Query(source, mode="warnings"))[0]) == 1
    assert len(idx.page(db, idx.Query(source, mode="file", value="/b.txt"))[0]) == 2
    case.close()


def test_case_window_paging_bookmark_and_zoom(tmp_path, monkeypatch):
    import pytest
    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets", exc_type=ImportError)
    from PySide6.QtTest import QTest

    from analizator.commands import Case
    from analizator.gui.app import MainWindow

    app = widgets.QApplication.instance() or widgets.QApplication([])
    folder = str(tmp_path / "timeline.noindex")
    case = Case(folder, "test", False)
    try:
        db = case.db._db
        setup(db)
        write(db, "run", (Record(FileEntry(f"/x{i}", i, "file", 3, mtime_ns=i*10**9)) for i in range(1000)))
        dns = event(22, 2000*10**9, QueryName="sample.invalid", QueryResults="192.0.2.1;")
        case.db.add_artifact(dns)
        case.db.add_artifact(event(3, 2001*10**9, DestinationIp="2001:db8::1", DestinationPort=443,
                                   Initiated="true"))
        task = event(4698, 2002*10**9, TaskName="<test>")
        task.data.update(channel="Security", provider="Microsoft-Windows-Security-Auditing")
        case.db.add_artifact(task)
        idx.project(db, SOURCE, 0)
        db.commit()
    finally:
        case.close()
    win = MainWindow()
    panel = win.ct.indexed

    def wait():
        for _ in range(300):
            app.processEvents()
            if not panel.job:
                return
            QTest.qWait(15)
        pytest.fail("timeline query timeout")

    try:
        win.show()
        assert win.open_case(folder, load_evidence=False)
        assert win.ct.build_timeline() == 0
        wait()
        assert len(panel.rows) == idx.PAGE and not win.ct.timeline_file
        panel.forward()
        wait()
        assert panel.rows[0]["ns"] == idx.PAGE*10**9
        panel.table.setCurrentItem(panel.table.topLevelItem(1))
        monkeypatch.setattr(widgets.QInputDialog, "getText", lambda *_: ("review", True))
        panel.bookmark(False)
        wait()
        panel.restore(1)
        wait()
        assert panel.selected()["ns"] == (idx.PAGE+1)*10**9
        panel.reset()
        wait()
        panel.from_path(ORIGIN, "/x123", "last")
        wait()
        assert panel.selected()["path"] == "/x123" and panel.query.reverse
        panel.navigate(panel.selected(), "range:5")
        wait()
        assert len(panel.rows) == 11
        panel.zoom(.5)
        wait()
        assert panel.query.lo > idx.MIN
        panel.go(idx.Query(panel.query.sid, lo=2000*10**9))
        wait()
        dns, net, task = [panel.table.topLevelItem(i) for i in range(3)]
        assert "sample.invalid" in dns.toolTip(0)
        assert "[2001:db8::1]:443" in net.text(2)
        assert "&lt;test&gt;" in task.toolTip(2)
        panel.table.setCurrentItem(dns)
        assert "sample.invalid" in panel.info.toPlainText()
        copied = []
        from types import SimpleNamespace
        monkeypatch.setattr("analizator.gui.event_details.QApplication",
                            SimpleNamespace(clipboard=lambda: SimpleNamespace(setText=copied.append)))
        panel.indicators.copy.click()
        assert copied == ["sample.invalid"]
        panel.from_artifact(panel.selected()["aid"], "range:1")
        wait()
        assert panel.selected()["ns"] == 2000*10**9
    finally:
        win.close()


def test_chain_direction():
    case = CaseDB(":memory:")
    db = case._db
    sid = setup(db)
    parent = "11111111-2222-3333-4444-555555555555"
    child = "11111111-2222-3333-4444-555555555556"
    for art in (event(1, 1, ProcessGuid=parent), event(1, 2, ProcessGuid=child, ParentProcessGuid=parent),
                event(22, 3, ProcessGuid=child, QueryName="example.invalid"), event(22, 4)):
        case.add_artifact(art)
    idx.project(db, SOURCE, 0)
    rows = idx.page(db, idx.Query(sid))[0]
    for query in (idx.Query(sid, hi=2, mode="before", anchor=rows[2]["eid"]),
                  idx.Query(sid, lo=2, mode="after", anchor=rows[0]["eid"])):
        assert len(idx.page(db, query)[0]) == 2
    case.close()
