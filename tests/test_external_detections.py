import json
from unittest import TestCase

from analizator.detect.external import parse

RULE = "932a2e82-f615-456d-88b6-57230e9ee57c"
SYSTEM = {"Computer": "PC", "EventID": 4625, "Channel": "Security", "EventRecordID": 44}
ROW = {"id": 8, "timestamp_ns": 200, "data": {"computer": "pc", "channel": "security",
                                             "event_id": 4625, "record_id": 44}}
EXPORTS = {
    "hayabusa": {"Computer": "PC", "Channel": "Sec", "EventID": "4625", "RecordID": "44",
                 "RuleTitle": "H", "RuleID": RULE, "Level": "med"},
    "chainsaw": {"name": "C", "kind": "individual", "level": "medium", "id": RULE,
                 "document": {"data": {"Event": {"System": SYSTEM}}}},
    "zircolite": {"title": "Z", "id": RULE, "rule_level": "medium", "matches": [SYSTEM]},
}


class TestExternal(TestCase):
    def test_group_and_provenance(self):
        keys = set()
        for engine, row in EXPORTS.items():
            raw = json.dumps([row]).encode()
            hits, skipped = parse(engine, raw, [ROW], "a.json")
            self.assertEqual(skipped, 0)
            self.assertEqual(hits[0].timestamp_ns, 200)
            data = hits[0].data
            self.assertEqual(data["severity"], "medium")
            self.assertEqual(data["group_key"], RULE + ":8")
            self.assertEqual(data["engine"], engine)
            keys.add(data["key"])
        self.assertEqual(len(keys), 3)

    def test_ambiguous_or_missing(self):
        raw = json.dumps(EXPORTS["hayabusa"]).encode() + b"\n{}\n"
        for rows in ([], [ROW, dict(ROW, id=9)]):
            hits, skipped = parse("hayabusa", raw, rows, "a.jsonl")
            self.assertEqual(skipped, 1)
            self.assertNotIn("artifact_id", hits[0].data)
            self.assertIsNone(hits[0].timestamp_ns)

    def test_unsupported(self):
        for raw in (b"[]", b"{", b'{"kind":"aggregate","name":"x"}'):
            with self.assertRaises(ValueError):
                parse("chainsaw", raw, [], "bad")
