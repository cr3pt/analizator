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

    def test_cross_engine_groups(self):
        from analizator.gui.relations import correlate

        def finding(i, engine, target):
            external = engine != "sigma"
            data = {"rule_id": RULE, "artifact_id": target, "engine": engine, "sha256": "1" * 64}
            return {"module": "detect.external" if external else "detect.sigma",
                    "kind": "external_detection" if external else "sigma_match", "detail": json.dumps(data),
                    "id": i, "path": str(i), "ts_ns": i, "time": str(i), "severity": "medium"}

        rows = [finding(1, "chainsaw", 10), finding(2, "chainsaw", 10), finding(3, "zircolite", 11)]
        self.assertFalse(correlate(rows))
        groups = correlate([*rows, finding(4, "sigma", 10), finding(5, "hayabusa", 10)])
        self.assertEqual(len(groups), 1)
        self.assertEqual((groups[0]["sources"], groups[0]["count"]), (3, 4))
        self.assertEqual(groups[0]["scope"], "#10")


def test_import_provenance_measures_original_bytes_not_suffix_or_export_claims():
    import hashlib

    from analizator.detect.external import parse_export

    for engine, row in EXPORTS.items():
        row = dict(row, engine_version="not-a-trusted-version", parser_version=999)
        for array in (False, True):
            raw = b"\xef\xbb\xbf\n" + json.dumps([row] if array else row).encode() + b"\n"
            result = parse_export(engine, raw, [ROW], "misleading.csv")
            profile = (("grouped-json" if array else "legacy-grouped-jsonl") if engine == "zircolite"
                       else ("json-array" if array else "jsonl"))
            meta = {"engine": engine, "parser_version": 1, "export_profile": profile, "engine_version": None,
                    "sha256": hashlib.sha256(raw).hexdigest()}
            assert result.provenance == meta
            (hit,) = result.artifacts
            assert {k: hit.data[k] for k in meta} == meta
            assert hit.data["key"] == f"{engine}:{meta['sha256']}:0:0"
