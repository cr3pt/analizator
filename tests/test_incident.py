"""Case-wide incident views. No Qt or external images needed."""
import json
import unittest

from analizator.gui.incident import overview, super_timeline
from analizator.gui.relations import correlate


def artifact(i, module="memory", ts=123, severity="info", detail="{}", kind="event", path="/a"):
    return dict(id=i, module=module, ts_ns=ts, time=str(ts) if ts is not None else "", path=path,
                kind=kind, severity=severity, detail=detail, attack="", tags="")


class IncidentTests(unittest.TestCase):
    def test_timeline(self):
        disk = dict(source="fs", kind="macb", ts_ns=45, path="/test", macb="M...")
        stale = dict(source="memory", kind="event", ts_ns=15, path="/old")
        rows, missing = super_timeline([disk, stale], [artifact(2), artifact(3, ts=None),
                                                       artifact(1, "windows.evtx", ts=0)])
        self.assertEqual(missing, 1)
        self.assertEqual([r["ts_ns"] for r in rows], [0, 45, 123])
        self.assertEqual([r.get("id") for r in rows], [1, None, 2])
        self.assertEqual(len({r["origin"] for r in rows}), 3)

    def test_case_only_ties(self):
        rows, _ = super_timeline([], [artifact(2), artifact(1)])
        self.assertEqual([r["id"] for r in rows], [1, 2])

    def test_overview(self):
        rows = [artifact(1, ts=None, severity="high"), artifact(2, ts=0, severity="info"),
                artifact(3, ts=1, severity="medium"), artifact(4, ts=77, severity="high"),
                artifact(5, ts=-1, severity="-")]
        rows[0]["attack"] = "T1000, T1000, T1100"
        rows[1]["attack"] = "T1100"
        stats = overview(rows)
        self.assertEqual(stats.techniques, {"T1000": 1, "T1100": 2})
        self.assertEqual(stats.levels["other"], 1)
        self.assertEqual(stats.undated, 1)
        self.assertEqual((stats.first, stats.last), ("-1", "77"))
        self.assertEqual([r["id"] for r in stats.findings], [4, 1, 3, 2, 5])
        self.assertFalse(overview([]).first)

    def test_url_groups(self):
        url = "https://example.org/a"
        rows = [artifact(i, kind="memory_url", ts=None, detail=json.dumps({"value": url})) for i in range(50)]
        self.assertFalse(correlate(rows))
        rows.append(artifact(50, "browser", kind="browser_download", severity="high",
                             detail=json.dumps({"urls": [url, url]})))
        group, = correlate(rows)
        self.assertEqual((group["count"], group["sources"], group["severity"]), (51, 2, "high"))
        self.assertEqual(group["matches"][0][1], "urls")

    def test_process_scope(self):
        def vol(i, path, plugin):
            return artifact(i, kind="vol_row", path=path, detail=json.dumps({"plugin": plugin, "row": {"PID": 42}}))
        a, b = vol(1, "/one", "pslist"), vol(2, "/two", "psscan")
        self.assertFalse(correlate([a, b]))
        group, = correlate([a, b, vol(3, "/one", "psscan")])
        self.assertEqual((group["scope"], group["count"]), ("/one", 2))

        def event(i, host, field):
            data = {"computer": host, "event_id": i, "fields": {field: "{01234567-aaaa-bbbb-cccc-0123456789ab}"}}
            return artifact(i, "windows.evtx", detail=json.dumps(data))
        a = event(1, "PC", "ProcessGuid")
        self.assertFalse(correlate([a, event(2, "other", "ParentProcessGuid")]))
        group, = correlate([a, event(2, "pc", "ParentProcessGuid")])
        self.assertEqual(group["scope"], "pc")

    def test_identifiers(self):
        data = json.dumps({"type": "elf", "build_id": "aa11"})
        rows = [artifact(1, kind="memory_image", detail=data),
                artifact(2, "disk", kind="binary_id", path="C:/App/Test", detail=data),
                artifact(3, "windows.evtx", detail=json.dumps({"fields": {"Image": r"c:\app\test", "CommandLine": "xyz"}})),
                artifact(4, kind="memory_shell_history", detail='{"command":"xyz"}'),
                artifact(5, detail="invalid"), artifact(6, detail="null")]
        self.assertEqual({g["value"] for g in correlate(rows)}, {"aa11", r"c:\app\test", "xyz"})
        for digest, expected in [("A"*64, 1), ("0"*64, 0), ("bad", 0)]:
            data = json.dumps({"sha256": digest})
            self.assertEqual(len(correlate([artifact(1, path="/a", detail=data),
                                            artifact(2, path="/b", detail=data.lower())])), expected)
