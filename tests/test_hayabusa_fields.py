import json
import tempfile
from pathlib import Path
from unittest import TestCase

from analizator.artifacts.evtx_binxml import Node
from analizator.artifacts.evtx_file import to_event
from analizator.detect.evtx_rules import Pack, load
from analizator.detect.hayabusa_fields import render
from analizator.gui.logon_model import source_rows
from tests.test_windows_rule_compatibility import row, sigma


class HayabusaFields(TestCase):
    def test_gateway_alias_and_details(self):
        pack = Pack()
        pack.add({"title": "test", "ruletype": "Hayabusa", "details": "%RdsGtwUsername% %RdsGtwErrorCode%",
                  "detection": {"selection": {"RdsGtwErrorCode": 0}}}, "test")
        root = Node("Event", children=[Node("System", children=[Node("EventID", children=[302])]),
                                       Node("UserData", children=[
                                           Node("Other", children=[Node("ErrorCode", children=["8"])]),
                                           Node("EventInfo", children=[Node("ErrorCode", children=["0"]),
                                                                       Node("Username", children=["user"])])])])
        hit, = pack.match([dict(row(1), data=to_event(root))])
        self.assertEqual(hit.data["details"], "user 0")
        root.children[1].children[1].name = "WrongBranch"
        self.assertFalse(list(pack.match([dict(row(1), data=to_event(root))])))

    def test_no_implicit_multi_selection(self):
        pack = Pack()
        pack.add({"title": "test", "ruletype": "Hayabusa",
                  "detection": {"a": {"EventID": 1}, "b": {"EventID": 2}}}, "two")
        pack.add({"title": "test", "detection": {"a": {"EventID": 1}}}, "sigma")
        self.assertEqual(set(pack.skipped), {"two", "sigma"})

    def test_channel(self):
        pack = Pack()
        for kind in ("Hayabusa", "Sigma"):
            pack.add({"title": kind, "ruletype": kind, "logsource": {"service": "security"},
                      "detection": {"s": {"Channel": "OAlerts", "EventID": 300}, "condition": "s"}}, kind)
        event = row(1, 300)
        event["data"]["channel"] = "OAlerts"
        self.assertEqual([a.data["title"] for a in pack.match([event, row(2, 300)])], ["Hayabusa"])

    def test_indexed_details(self):
        self.assertEqual(render("%Data[1]% %Data[3]% %Data[2]%", {"Data": ["%Data[2]%", "text"]}),
                         "%Data[2]% n/a text")

    def test_alias_file(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp, "config", "eventkey_alias.txt")
            path.parent.mkdir()
            path.write_text("Alias,EventKey\nMyKey,Event.EventData.Name\n")
            pack = load(temp)
            sigma(pack, "test", {"MyKey": "x"})
            self.assertEqual(len(list(pack.match([row(1, Name="x")]))), 1)
            path.write_text("EventID,Event.EventData.Name\n")
            with self.assertRaises(ValueError):
                load(temp)

    def test_source_rows(self):
        rows = [{"id": n, "module": "windows.evtx"} for n in range(1, 5)]
        selected = {"kind": "evtx_rule_match", "detail": json.dumps({"artifact_ids": [2, 1, 2, 3], "artifact_id": 3})}
        self.assertEqual([r["id"] for r in source_rows(selected, rows)], [2, 1, 3])
        selected["detail"] = json.dumps({"first_artifact_id": 1, "artifact_id": 3})
        self.assertEqual([r["id"] for r in source_rows(selected, rows)], [1, 3])

    def test_bounded_count_sources(self):
        pack = Pack()
        sigma(pack, "burst", {"EventID": 4625}, "s | count() by IpAddress >= 130", timeframe="5m")
        hit, = pack.match([row(n) for n in range(1, 131)])
        self.assertEqual(hit.data["artifact_ids"], [*range(1, 128), 130])
        self.assertEqual(hit.data["omitted_artifact_ids"], 2)
        self.assertEqual(hit.data["count"], 130)
