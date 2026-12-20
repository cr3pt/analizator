"""Coverage probes for the LogonTracer event list and YARA-X result adapters."""
import json
from types import SimpleNamespace
from unittest import TestCase

from analizator.contracts.types import FileEntry
from analizator.detect.evtx_rules import load
from analizator.detect.logons import correlate
from analizator.detect.yara_scan import _match
from analizator.gui.logon_model import Paths
from analizator.memory.scan import OVERLAP, _yara

# JPCERTCC/LogonTracer 638c1a4, logontracer.py EVENT_ID. 1102 is handled separately.
EVENTS = (4624, 4625, 4662, 4768, 4769, 4776, 4672, 4720, 4726, 4728, 4729,
          4732, 4733, 4756, 4757, 4719, 5137, 5141)


def event(eid):
    fields = {"TargetUserName": "alice", "IpAddress": "192.0.2.1"}
    if eid in (4624, 4625):
        fields["LogonType"] = 3
    return {"id": eid, "timestamp_ns": 10**9, "source_path": "Security.evtx",
            "data": {"event_id": eid, "record_id": eid, "channel": "Security",
                     "computer": "dc", "fields": fields}}


class LogonCoverage(TestCase):
    def test_graph_and_view_have_different_scopes(self):
        rows = [event(eid) for eid in (*EVENTS, 4771, 1102)]
        paths = Paths()
        for row in rows * 2:
            paths.add({"module": "windows.evtx", "kind": "evtx_event",
                       "ts_ns": row["timestamp_ns"], "detail": json.dumps(row["data"])})
        self.assertEqual({key[-1] for key in paths.routes}, {4624, 4625, 4768, 4769, 4771})
        self.assertEqual(paths.duplicates, 5)
        result = correlate(rows * 2)
        self.assertEqual({key[-1] for key in result.edges}, {4624, 4625})
        self.assertEqual(sum(result.edges.values()), 2)
        self.assertFalse(result.alerts)
        hit, = load("builtin").match(rows)
        self.assertEqual(hit.data["artifact_id"], 1102)

    def test_service_logon_is_not_a_network_edge(self):
        row = event(4624)
        row["data"]["fields"]["LogonType"] = 5
        self.assertFalse(correlate([row]).edges)


def rule(offsets):
    matches = [SimpleNamespace(offset=i, length=6) for i in offsets]
    return SimpleNamespace(identifier="test", namespace="default", metadata=[], tags=[],
                           patterns=[SimpleNamespace(identifier="$a", matches=matches)])


def fixed_scanner(*rules):
    return SimpleNamespace(scan=lambda _: SimpleNamespace(matching_rules=rules))


class YaraCoverage(TestCase):
    def test_file_location_limit(self):
        entry = FileEntry("sample", 1, "file", 126)
        for count in (20, 21):
            data = _match(entry, rule(range(0, count * 6, 6))).data
            self.assertEqual(data["matches_truncated"], count > 20)
            self.assertEqual([m["offset"] for m in data["matches"]], list(range(0, 120, 6)))

    def test_memory_boundary(self):
        def scan(buf):
            return SimpleNamespace(matching_rules=[rule([buf.index(b"foobar")])])

        scanner = SimpleNamespace(scan=scan)
        tail = b"foobar".ljust(OVERLAP, b" ")
        self.assertFalse(list(_yara(scanner, 100, b"prefix" + tail, False, 200)))
        hit, = _yara(scanner, 106, tail, True, 206)
        self.assertEqual(hit.data["matches"], [
            {"pattern": "$a", "phys": 106, "file_offset": 206, "length": 6}])

    def test_memory_keeps_earliest_locations(self):
        scanner = fixed_scanner(rule(range(120, -1, -6)))
        hit, = _yara(scanner, 100, bytes(126), True, 200)
        self.assertEqual([m["phys"] for m in hit.data["matches"]], list(range(100, 220, 6)))
        self.assertEqual(hit.data["phys"], 100)
        self.assertTrue(hit.data["matches_truncated"])

    def test_memory_limit_excludes_overlap(self):
        for count in (20, 21):
            current = rule(iter([*range(count), 21, 22]))
            scanner = fixed_scanner(current)
            hit, = _yara(scanner, 100, bytes(21 + OVERLAP), False, 200)
            self.assertEqual(hit.data["matches_truncated"], count > 20)
            self.assertEqual([m["file_offset"] for m in hit.data["matches"]], list(range(200, 220)))

    def test_memory_condition_only_and_overlap_only(self):
        scanner = fixed_scanner(rule(iter([8])), rule([]))
        hit, = _yara(scanner, 100, bytes(8 + OVERLAP), False, 200)
        self.assertEqual(hit.data["phys"], 100)
        self.assertEqual(hit.data["matches"], [])
        self.assertFalse(hit.data["matches_truncated"])

    def test_memory_ties_preserve_pattern_order(self):
        current = rule([7] * 19 + [15])
        second = rule([7]).patterns[0]
        second.identifier = "$b"
        current.patterns.append(second)
        scanner = fixed_scanner(current)
        hit, = _yara(scanner, 0, bytes(32), True, 0)
        self.assertEqual([m["pattern"] for m in hit.data["matches"]], ["$a"] * 19 + ["$b"])
        self.assertTrue(hit.data["matches_truncated"])
