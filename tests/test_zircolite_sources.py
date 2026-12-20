import json
import tempfile
from pathlib import Path
from unittest import TestCase

from analizator.detect.evtx_rules import Pack, load
from analizator.detect.zircolite_plan import FULLTEXT
from tests.test_windows_rule_compatibility import row
from tests.test_zircolite_plan import plan


def multi():
    doc = plan()
    doc["title"] = "pair"
    spec = doc["correlation_plan"]
    spec.update(source_tables={"0": "security", "1": "sysmon"},
                required_fields={t: ["row_id", "EventID", "Computer"] for t in ("security", "sysmon")},
                prepare=[{"name": "sigma_input", "indexes": [["host"]],
                          "select": "SELECT a.row_id AS sid, b.row_id AS pid, a.Computer AS host "
                                    "FROM security a JOIN sysmon b ON a.Computer=b.Computer "
                                    "WHERE a.EventID=4624 AND b.EventID=1"}],
                query="SELECT json_array('0:' || sid, '1:' || pid) AS event_ids, 'temporal' AS metric_name, "
                      "2 AS metric_value, json_object('Computer',host) AS group_keys, "
                      "0 AS window_start, 10 AS window_end FROM sigma_input")
    return doc


def pair(host="pc"):
    a, b = row(2, 4624), row(1, 1)
    a["data"]["computer"] = "pc"
    b["data"].update(channel="Microsoft-Windows-Sysmon/Operational", computer=host)
    return [b, a]


class ChannelSources(TestCase):
    def test_scoped_evidence(self):
        pack = Pack()
        pack.add(multi(), "multi")
        pack.add(plan(), "logs")
        self.assertFalse(pack.skipped)
        self.assertFalse(list(pack.match(pair("other"))))
        hits = list(pack.match(pair() + [row(3), row(4)]))
        self.assertEqual(len(hits), 2)
        hit, = [h for h in hits if "artifact_sources" in h.data]
        self.assertEqual(hit.data["artifact_ids"], [1, 2])
        self.assertEqual(hit.data["artifact_sources"], ["sysmon", "security"])

    def test_wrong_origin(self):
        pack = Pack()
        spec = (doc := multi())["correlation_plan"]
        spec["query"] = spec["query"].replace("'0:'", "'1:'")
        pack.add(doc, "multi")
        with self.assertRaisesRegex(ValueError, "declared source"):
            list(pack.match(pair()))

    def test_reject_invalid_sources(self):
        for name in ("logs", "other", "security", "origins"):
            pack = Pack()
            spec = (doc := multi())["correlation_plan"]
            spec["source_tables"]["1"] = name
            spec["required_fields"][name] = spec["required_fields"].pop("sysmon")
            spec["prepare"][0]["select"] = spec["prepare"][0]["select"].replace("sysmon", name)
            pack.add(doc, "multi")
            self.assertTrue(pack.skipped)

    def test_scoped_text(self):
        spec = (doc := multi())["correlation_plan"]
        ft = [dict(FULLTEXT[0], table="security")]
        doc.update(schema_version=3, fulltext=ft)
        spec.update(version=3, fulltext=ft)
        spec["required_fields"]["security"].append("_sigma_fulltext")
        spec["prepare"][0]["select"] += " AND a._sigma_fulltext LIKE '%needle%'"
        pack = Pack()
        pack.add(doc, "multi")
        rows = pair()
        rows[1]["data"]["source_values_v1"] = "needle"
        self.assertEqual(len(list(pack.match(rows))), 1)
        self.assertFalse(list(pack.match(pair())))
        self.assertEqual(pack.incomplete["multi"], 1)

    def test_custom_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            (root / "config").mkdir()
            cfg = root / "config" / "zircolite_sources.json"
            cfg.write_text('{"custom":"MyApp/Admin"}')
            (root / "rules.json").write_text(json.dumps([multi()]).replace("sysmon", "custom"))
            pack = load(str(root))
            self.assertFalse(pack.skipped)
            rows = pair()
            rows[0]["data"]["channel"] = "MYAPP/admin"
            self.assertEqual(len(list(pack.match(rows))), 1)
            cfg.write_text('{"logs":"Security"}')
            with self.assertRaises(ValueError):
                load(str(root))
