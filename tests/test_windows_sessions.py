from itertools import chain
from unittest import TestCase

from analizator.casedb import CaseDB
from analizator.commands_correlate import graph
from analizator.contracts.types import Artifact
from analizator.detect.logons import correlate

GUID = "{539BB68A-379F-43E3-9A79-266E25C38067}"


def event(i, eid, host="jump", **fields):
    data = {"TargetDomainName": "LAB", "TargetUserName": "alex", "TargetLogonId": "0x12",
            "LogonType": 10, "IpAddress": "192.0.2.4", **fields}
    return {"id": i, "timestamp_ns": i * 10**9, "source_path": "Security.evtx",
            "data": {"channel": "Security", "computer": host, "event_id": eid, "record_id": i,
                     "fields": data}}


def use(i):
    return event(i, 4648, SubjectLogonId="0x0012", SubjectUserName="alex", SubjectDomainName="lab",
                 TargetServerName="files", TargetUserName="bill", TargetLogonGuid=GUID)


def target(i):
    return event(i, 4624, "FILES", LogonType=3, TargetUserName="bill", TargetLogonId="0x122",
                 IpAddress="192.0.2.9", LogonGuid=GUID.strip("{}").lower())


class TestWindowsSessions(TestCase):
    def test_completed_and_hop(self):
        rows = [event(1, 4624), use(2), target(5), event(7, 4634, TargetLogonId=18)]
        results = correlate(rows, 3)
        self.assertEqual(len(results.alerts), 1)
        self.assertEqual(results.alerts[0].data["artifact_ids"], [1, 2, 5])
        self.assertEqual(results.alerts[0].data["rule"], "possible_lateral_movement")
        self.assertEqual(results.sessions[0].data["duration_ns"], 6 * 10**9)
        self.assertEqual(results.sessions[0].data["artifact_ids"], [1, 7])
        self.assertIn("6.000 s", graph(results, True))
        self.assertFalse(correlate(rows, 2).alerts)

    def test_no_session_across_reboot_or_reuse(self):
        for stop in (event(3, 4608), event(3, 4609), event(3, 4624, LogonType=2),
                     event(3, 4624, TargetUserName="other")):
            results = correlate([event(1, 4624), use(2), stop, target(4), event(5, 4634)])
            self.assertFalse(results.alerts)
            self.assertFalse(results.sessions)

    def test_logoff_host_and_time(self):
        result = correlate([event(1, 4624), use(2), event(3, 4634, "other"),
                            event(4, 4634), target(5)])
        self.assertEqual(result.sessions[0].data["artifact_ids"], [1, 4])
        self.assertFalse(result.alerts)

    def test_no_guessing(self):
        for field, value in [("TargetLogonGuid", "{00000000-0000-0000-0000-000000000000}"),
                             ("TargetLogonGuid", "bad"), ("SubjectLogonId", "0"),
                             ("SubjectUserName", "other"), ("TargetDomainName", ""),
                             ("TargetServerName", "other"), ("TargetUserName", "other")]:
            step = use(2)
            step["data"]["fields"][field] = value
            self.assertFalse(correlate([event(1, 4624), step, target(3)]).alerts, field)
        self.assertFalse(correlate([event(1, 4624), use(2), use(3), target(4)]).alerts)

    def test_recovered_and_incomplete(self):
        for k, v in [("channel", "System"), ("recovered", True)]:
            row = event(1, 4624)
            row["data"][k] = v
            self.assertFalse(correlate([row, event(2, 4634)]).sessions)
        self.assertFalse(correlate([event(1, 4624), event(2, 4647)]).sessions)

    def test_batch_is_atomic_and_idempotent(self):
        db = CaseDB(":memory:")
        self.addCleanup(db.close)
        results = correlate([event(1, 4624), use(2), target(3), event(4, 4634)])
        with self.assertRaises(ValueError):
            db.append_logon_results([*results.sessions, Artifact("other", "x", "x", data={"key": "bad"})])
        self.assertEqual(db.artifacts(), [])
        self.assertEqual(db.append_logon_results(chain(results.alerts, results.sessions)), (1, 1))
        self.assertEqual(db.append_logon_results(chain(results.alerts, results.sessions)), (0, 0))
        self.assertEqual(len(db.artifacts()), 2)

    def test_source_rows_and_routes(self):
        import json

        from analizator.gui.logon_model import derived_route, source_refs, source_rows

        results = correlate([event(1, 4624), use(2), target(3), event(4, 4634)])
        rows = [{"id": i, "module": "windows.evtx", "kind": "evtx_event"} for i in [3, 4, 1, 2]]
        for art, code in ((results.sessions[0], -1), (results.alerts[0], -2)):
            row = {"module": art.module, "kind": art.kind, "detail": json.dumps(art.data)}
            route = derived_route(row)
            assert route is not None
            self.assertEqual(route[-1], code)
            self.assertEqual([x["id"] for x in source_rows(source_refs(row), rows)], art.data["artifact_ids"])

    def test_duplicate_export_of_same_4648(self):
        step = use(2)
        results = correlate([event(1, 4624), step, dict(step, id=22), target(3)])
        self.assertEqual(results.alerts[0].data["artifact_ids"], [1, 2, 3])

    def test_inactive_source_does_not_mask_live_use_on_another_host(self):
        for stop in (event(3, 4634), event(3, 4608), event(3, 4609),
                     event(3, 4624, LogonType=2), event(3, 4624, TargetUserName="other")):
            with self.subTest(stop=stop):
                fresh = use(5)
                fresh["data"]["computer"] = "jump2"
                rows = [event(1, 4624), use(2), stop, event(4, 4624, "jump2"), fresh, target(6)]
                hit, = correlate(rows, window=5).alerts
                self.assertEqual(hit.data["source_computer"], "jump2")
                self.assertEqual(hit.data["artifact_ids"], [4, 5, 6])
                # Expiring the removed use must not remove the newer one or raise.
                later, = correlate([*rows[:-1], target(8)], window=5).alerts
                self.assertEqual(later.data["artifact_ids"], [4, 5, 8])

    def test_two_live_sources_remain_ambiguous(self):
        other = use(4)
        other["data"]["computer"] = "jump2"
        rows = [event(1, 4624), use(2), event(3, 4624, "jump2"), other, target(5)]
        self.assertFalse(correlate(rows, window=5).alerts)

    def test_logoff_removes_only_its_own_pending_uses(self):
        other = use(5)
        other["data"]["computer"] = "jump2"
        rows = [event(1, 4624), use(2), use(3), event(4, 4624, "jump2"), other,
                event(6, 4634), target(7), target(12)]
        result = correlate(rows, window=5)
        self.assertEqual([a.data["artifact_ids"] for a in result.alerts], [[4, 5, 7]])
        self.assertEqual([s.data["artifact_ids"] for s in result.sessions], [[1, 6]])
