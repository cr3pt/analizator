from unittest import TestCase

from analizator.artifacts.evtx_binxml import Node
from analizator.artifacts.evtx_file import source_values
from analizator.detect.evtx_rules import Pack
from analizator.detect.zircolite_plan import FULLTEXT
from tests.test_windows_rule_compatibility import row


def plan():
    return {
        "title": "burst", "schema_version": 2, "correlation": True,
        "correlation_plan": {
            "version": 2, "sqlite_min_version": "3.38.0", "source_tables": {"0": "logs"},
            "event_id_field": "row_id", "required_fields": {"logs": ["row_id", "EventID", "IpAddress"]},
            "prepare": [{"name": "sigma_input", "indexes": [["ip"]],
                         "select": "SELECT row_id AS id, IpAddress AS ip FROM logs WHERE EventID = 4625"}],
            "query": "SELECT json_group_array('0:' || id) AS event_ids, 'event_count' AS metric_name, "
                     "COUNT(*) AS metric_value, json_object('IpAddress',ip) AS group_keys, "
                     "0 AS window_start, 10 AS window_end FROM sigma_input GROUP BY ip HAVING COUNT(*) >= 2",
        },
    }


def keyword():
    return {"title": "keyword", "schema_version": 3, "fulltext": FULLTEXT,
            "rule": ["SELECT * FROM logs WHERE `_sigma_fulltext` LIKE '%needle%' "
                     "AND NOT COALESCE((Missing = 'x'), 0)"]}


class ZircolitePlans(TestCase):
    def test_grouped_evidence(self):
        pack = Pack()
        pack.add(plan(), "plan")
        self.assertFalse(pack.skipped)
        for _ in range(2):
            hit, = pack.match([row(1), row(2, 4624), row(3, ip="other"), row(4)])
            self.assertEqual(hit.data["artifact_ids"], [1, 4])
            self.assertEqual(hit.data["artifact_id"], 4)
            self.assertEqual(hit.data["count"], 2)
            self.assertEqual(hit.data["group"], {"IpAddress": "client"})

    def test_plan_rejects_foreign_access(self):
        for sql in ("SELECT * FROM origins", "SELECT * FROM sqlite_schema", "SELECT * FROM artifacts",
                    "SELECT load_extension('test')", "SELECT 1; SELECT 2", "ATTACH ':memory:' AS other",
                    "WITH x AS (SELECT 1) DELETE FROM logs RETURNING row_id",
                    "SELECT * FROM pragma_database_list"):
            with self.subTest(sql=sql):
                doc = plan()
                doc["correlation_plan"]["prepare"][0]["select"] = sql
                pack = Pack()
                pack.add(doc, "bad")
                self.assertIn("bad", pack.skipped)
                self.assertFalse(pack.counts)

    def test_malformed_stage(self):
        doc = plan()
        doc["correlation_plan"]["prepare"][0]["name"] = "sigma_x; DROP TABLE logs"
        pack = Pack()
        pack.add(doc, "bad")
        self.assertIn("bad", pack.skipped)

    def test_source_before_mapping(self):
        root = Node("Event", children=[Node("Data", {"Name": "Z"}, ["last"]),
                                       Node("Data", {"Name": "A"}, [True, "needle"])])
        self.assertEqual(source_values(root), "true\nneedle\nlast")
        self.assertIsNone(source_values(Node("Data", children=["x" * 65536])))
        pack = Pack()
        pack.add(keyword(), "keyword")
        self.assertFalse(pack.skipped)
        old = row(1, _sigma_fulltext="needle")
        current = row(2)
        current["data"]["source_values_v1"] = source_values(root)
        hit, = pack.match([old, current])
        self.assertEqual(hit.data["artifact_id"], 2)
        self.assertEqual(pack.incomplete, {"keyword": 1})
        self.assertEqual(len(list(pack.match([current]))), 1)
        self.assertFalse(pack.incomplete)

    def test_keyword_plan_requires_coverage(self):
        doc = plan()
        doc.update(schema_version=3, fulltext=FULLTEXT)
        spec = doc["correlation_plan"]
        spec.update(version=3, fulltext=FULLTEXT)
        spec["required_fields"]["logs"].append("_sigma_fulltext")
        spec["prepare"][0]["select"] += " AND _sigma_fulltext LIKE '%needle%'"
        pack = Pack()
        pack.add(doc, "plan")
        self.assertFalse(pack.skipped)
        rows = [row(1), row(2)]
        for item in rows:
            item["data"]["source_values_v1"] = "needle"
        self.assertEqual(len(list(pack.match(rows))), 1)
        self.assertFalse(list(pack.match([*rows, row(3)])))
        self.assertEqual(pack.incomplete, {"plan": 1})

    def test_schema_mismatch(self):
        pack = Pack()
        for idx, doc in enumerate([dict(keyword(), fulltext=[]), dict(keyword(), schema_version=2),
                                   dict(plan(), schema_version=3, fulltext=FULLTEXT)]):
            pack.add(doc, str(idx))
        self.assertEqual(len(pack.skipped), 3)
