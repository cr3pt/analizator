import json
from unittest import TestCase

from analizator.gui import jobs
from analizator.gui.logon_model import Paths, evidence


def sample(i, host="SRV", eid=4624, user="Alice", ip="192.0.2.1"):
    data = {"channel": "Security", "computer": host, "event_id": eid, "record_id": i,
            "fields": {"TargetUserName": user, "TargetDomainName": "LAB", "IpAddress": ip}}
    if eid in (4624, 4625):
        data["fields"]["LogonType"] = 3
    return {"id": i, "ts_ns": i, "module": "windows.evtx", "kind": "evtx_event",
            "time": str(i), "path": "Security.evtx", "severity": "info", "detail": json.dumps(data)}


class TestPaths(TestCase):
    def test_multiple_and_kerberos(self):
        paths = Paths()
        for row in (sample(4), sample(2, "other", 4625), sample(5, "KDC", 4768),
                    sample(6, "KDC", 4769), sample(7, "KDC", 4771), sample(8, "other", user="Bob")):
            paths.add(row)
        self.assertFalse(list(paths.matching("", True)))
        self.assertEqual(len(list(paths.matching("kerberos KDC"))), 3)
        paths.add(sample(1, "other", ip="::ffff:192.0.2.1"))
        self.assertEqual([r["id"] for r in evidence(paths, paths.matching("4624", True))], [1, 4])
        self.assertEqual(len(list(paths.matching("other ALICE 4625"))), 1)

    def test_duplicates_and_bad_rows(self):
        paths = Paths()
        row = sample(10)
        for r in (row, dict(row, id=22), dict(row, detail="{"), sample(12, ip="-"),
                  dict(row, ts_ns=None), dict(row, module="unrelated")):
            paths.add(r)
        self.assertEqual((len(paths.routes), paths.duplicates, paths.skipped), (1, 1, 3))
        self.assertIs(evidence(paths, paths.routes)[0], row)

    def test_job_arguments(self):
        self.assertEqual(jobs.logon_job("case A", "exam", 20, 3).args,
                         ("correlate", "--case", "case A", "--examiner", "exam", "--window", "20",
                          "--threshold", "3"))
        self.assertEqual(jobs.detections_job("c", None, "chainsaw", "a b.json").args,
                         ("import-detections", "--case", "c", "--engine", "chainsaw", "--input", "a b.json", "--json"))

    def test_multiple_hosts_window(self):
        from analizator.detect.logons import correlate

        def rows(last="pc1"):
            for i, host in enumerate(["pc1", "pc1", "pc2", "pc3", last], 1):
                row = sample(i, host)
                yield dict(row, timestamp_ns=i * 10**9, source_path=row["path"], data=json.loads(row["detail"]))

        hits = correlate(rows(), 2, 3).alerts
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0].data["rule"], "multiple_hosts")
        self.assertEqual(hits[0].data["artifact_ids"], [2, 3, 4])
        self.assertFalse(correlate(rows(), 1, 3).alerts)
        self.assertEqual(len(correlate(rows("pc4"), 2, 3).alerts), 2)


def test_logon_tab(monkeypatch):
    from types import SimpleNamespace

    import pytest

    monkeypatch.setenv("QT_QPA_PLATFORM", "offscreen")
    widgets = pytest.importorskip("PySide6.QtWidgets")
    from analizator.gui.logon_view import Logons

    app = widgets.QApplication.instance() or widgets.QApplication([])
    calls = []
    win = SimpleNamespace(case=SimpleNamespace(dir="case"), examiner="test",
                          ct=SimpleNamespace(locate_event=calls.append), run_background=calls.append,
                          artifacts=SimpleNamespace(predicate=None, all_rows=[
                              sample(1), sample(2, "server2"), sample(3, "KDC", 4769)]))
    tab = Logons(win)
    try:
        tab.show()
        tab.populate()
        tab._step()
        app.processEvents()
        assert len(tab.members.all_rows) == 3
        tab.multi.setChecked(True)
        tab.tree.setCurrentItem(tab.nodes[("192.0.2.1", "lab\\alice", "srv")])
        assert len(tab.members.all_rows) == 1
        tab.members.view.selectRow(0)
        tab._locate()
        tab.run_btn.click()
        assert calls[0] == 1 and calls[1].args[0] == "correlate"
        win.artifacts.predicate = lambda row: row["ts_ns"] > 1
        tab.refresh()
        tab._step()
        assert not tab.filtered
        tab.multi.setChecked(False)
        assert len(tab.filtered) == 2
        win.artifacts.all_rows = []
        tab.refresh()
        tab._step()
        assert not tab.members.all_rows
    finally:
        tab.close()
