from unittest import TestCase
from unittest.mock import patch

from analizator.detect.evtx_rules import Pack
from analizator.detect.windows_sigma import selection_ids
from tests.test_windows_rule_compatibility import row, sigma
from tests.test_zircolite_plan import plan


class EventStream(TestCase):
    def test_skip_unused_engines(self):
        pack = Pack()
        sigma(pack, "security", {"EventID": 4624})
        pack.add({"title": "cs", "kind": "evtx", "filter": {"Event.System.EventID": 3}}, "cs")
        pack.add({"title": "z", "rule": ["SELECT * FROM logs WHERE EventID=4"]}, "z")
        with (patch("analizator.detect.evtx_rules.tau_fields") as tau,
              patch("analizator.detect.evtx_rules.event_columns") as columns,
              patch("analizator.detect.evtx_rules.view") as aliases):
            hits = list(pack.match([row(1, 4624), row(2, 99)]))
            self.assertEqual([x.data["title"] for x in hits], ["security"])
            tau.assert_not_called()
            columns.assert_not_called()
            aliases.assert_not_called()

    def test_time_and_ecs(self):
        pack = Pack()
        pack.add({"title": "z", "rule": ["SELECT * FROM logs WHERE EventID=4688 AND "
                  "SystemTime LIKE '1970-01-01%' AND `process.name`='file.exe'"]}, "z")
        hit, = pack.match([row(1, 4688, NewProcessName=r"C:\path\file.exe")])
        self.assertEqual(hit.data["artifact_id"], 1)

    def test_plan_receives_non_indexed_rows(self):
        pack = Pack()
        pack.add(plan(), "plan")
        sigma(pack, "unrelated", {"EventID": 42})
        hit, = pack.match([row(1), row(2)])
        self.assertEqual(hit.data["artifact_ids"], [1, 2])

    def test_sigma_index_requires_positive_constraint(self):
        selection = {"s": {"EventID": [1, 2]}, "excluded": {"Name": "ignore"}}
        for expr, expected in (("s and not excluded", {"1", "2"}), ("not s", set()),
                               ("s or excluded", set()), ("s and not excluded or excluded", set()),
                               (["s", "excluded"], set())):
            with self.subTest(expr=expr):
                self.assertEqual(selection_ids(dict(selection, condition=expr)), expected)
        pack = Pack()
        pack.add({"title": "example", "detection": dict(selection, condition="s and not excluded")}, "rule")
        events = [row(1, 1), row(2, 2, Name="ignore"), row(3, 5), row(4, 2)]
        indexed = [hit.data for hit in pack.match(events)]
        pack.general.extend(pack.indexed["1"])
        pack.indexed.clear()
        self.assertEqual(indexed, [hit.data for hit in pack.match(events)])
        self.assertEqual([h["artifact_id"] for h in indexed], [1, 4])

    def test_ascii_only_nocase(self):
        pack = Pack()
        pack.add({"title": "z", "rule": ["SELECT * FROM logs WHERE Name='ŁÓDŹ'"]}, "z")
        hit, = pack.match([row(1, Name="łódź"), row(2, Name="ŁÓdŹ")])
        self.assertEqual(hit.data["artifact_id"], 2)
