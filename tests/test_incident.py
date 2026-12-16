"""Case-wide incident views. No Qt or external images needed."""
import unittest

from analizator.gui.incident import super_timeline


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
