import json
from unittest import TestCase

from analizator.artifacts.evtx_binxml import FileTime, Node, value
from analizator.artifacts.evtx_file import to_event
from analizator.detect.evtx_rules import Pack


def example():
    root = Node("Event", children=[
        Node("System", children=[
            Node("EventID", children=[4624]),
            Node("Provider", {"Name": "demo", "Guid": value(15, b"\xab" * 16)}),
            Node("TimeCreated", {"SystemTime": FileTime(123456700)}),
            Node("Execution", {"ProcessID": 401})]),
        Node("EventData", children=[
            Node("Data", {"Name": "Typed"}, [value(21, (999).to_bytes(8, "little"))]),
            Node("Data", {"Name": "Text"}, ["0x000003e7"]),
            Node("Data", {"Name": "Method"}, ["abc  "]),
            Node("Data", {"Name": "Type"}, [5])])])
    data = to_event(root)
    assert data is not None
    return {"id": 1, "source_path": "test", "timestamp_ns": data["time_ns"],
            "data": json.loads(json.dumps(data, sort_keys=True))}


class Reference(TestCase):
    def test_separate_projections(self):
        row = example()
        self.assertEqual(row["data"]["fields"], {"Method": "abc", "Type": "5", "Text": "0x000003e7",
                                                "Typed": "0x00000000000003e7"})
        pack = Pack()
        fields = [{"name": key, "to": "Event.EventData." + key} for key in ["Typed", "Text", "Type", "Method"]]
        pack.add({"title": "test", "kind": "evtx", "fields": fields, "filter": {
            "Event.EventData.Typed": "0x3e7",
            "Event.EventData.Text": "0x000003e7",
            "Event.EventData.Method": "abc  ",
            "Event.System.TimeCreated_attributes.SystemTime": "1970-01-01T00:00:00.1234567Z",
            "Event.System.Provider_attributes.Guid": "{abababab-abab-abab-abab-abababababab}",
            "Event.System.Execution_attributes.ProcessID": 401}}, "test")
        pack.add({"title": "standard", "detection": {"s": {"Method": "abc  "}, "condition": "s"}}, "sigma")
        chainsaw, sigma = pack.match([row])
        self.assertEqual(chainsaw.data["display_fields"],
                         {"Typed": "0x3e7", "Text": "0x000003e7", "Type": 5, "Method": "abc  "})
        self.assertNotIn("display_fields", sigma.data)

    def test_optional_output_does_not_change_hit(self):
        pack = Pack()
        pack.add({"title": "test", "kind": "evtx", "filter": {"Event.System.EventID": 4624},
                  "fields": [{"name": "missing", "to": "Event.EventData.Absent"},
                             {"name": "bad", "to": "Unknown"}, {"name": "ID", "to": "Event.System.EventID"}]}, "test")
        hit, = pack.match([example()])
        self.assertEqual(hit.data["display_fields"], {"ID": 4624})
        self.assertEqual(hit.data["key"], str(hit.data["rule_sha256"]) + ":1")

    def test_containers(self):
        pack = Pack()
        fields = [
            {"name": "path", "to": "obj.ref", "container": {"format": "json", "field": "Event.EventData.rv"}},
            {"name": "host", "to": "Host", "container": {"format": "kv", "field": "Event.EventData.Data.#text[1]",
                                                         "delimiter": "\r\n\t", "separator": "="}},
        ]
        pack.add({"title": "test", "kind": "evtx", "fields": fields, "filter": {"Event.System.EventID": 4624}}, "test")
        row = example()
        row["data"]["fields"].update(rv='{"obj":{"ref":"sample"}}', Data=["x", "N=1\r\n\tHost=foo=bar"])
        self.assertEqual(next(pack.match([row])).data["display_fields"], {"path": "sample", "host": "foo=bar"})
        row["data"]["fields"].update(rv="{", Data=[])
        self.assertEqual(next(pack.match([row])).data["display_fields"], {})
