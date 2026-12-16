"""Case-wide incident views. No Qt or external images needed."""
import unittest

from analizator.gui.incident import overview, super_timeline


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
