from unittest import TestCase

from analizator.artifacts.evtx_binxml import Node
from analizator.artifacts.evtx_file import to_event
from analizator.detect.chainsaw_rules import compile_tau, required_event_ids
from analizator.detect.evtx_rules import Pack
from analizator.detect.sigma_rule import Unsupported
from tests.test_windows_rule_compatibility import row


def pack_for(body):
    pack = Pack()
    pack.add({"title": "sample", "kind": "evtx", "filter": body}, "example")
    return pack


class TauTests(TestCase):
    def test_numeric_and_string_operands(self):
        match = compile_tau({"condition": "int(N) >= 12 and flt(Cost) < 2.5 and str(X) == str(Y)"})
        sample = {"N": "12", "Cost": 1.5, "X": "12", "Y": 12}
        self.assertTrue(match(sample))
        for change in ({"Cost": "nan"}, {"N": "12.5"}, {"Y": 13}, {"X": None}):
            self.assertFalse(match({**sample, **change}))
        self.assertTrue(compile_tau({"int(N)": 1, "str(A)": "12", "flt(B)": 2.5})(
            {"N": "01", "A": 12, "B": "2.5"}))

    def test_missing_is_not_negated_to_true(self):
        check = compile_tau({"condition": "not bad", "bad": {"key": "x"}})
        self.assertFalse(check({}))
        self.assertTrue(check({"key": "y"}))
        self.assertFalse(compile_tau({"not(key)": ["a", "b"]})({}))
        self.assertFalse(compile_tau({"key": None})({}))
        self.assertTrue(compile_tau({"key": None})({"key": None}))

    def test_array_index_and_bounds(self):
        pack = pack_for({"Event.EventData.Data[1]": "ok"})
        rows = [row(1, Data=["0", "ok"]), row(2, Data=["ok"]), row(3, Data="ok")]
        self.assertEqual([x.data["artifact_id"] for x in pack.match(rows)], [1])
        self.assertTrue(compile_tau({"nested": {"item[0]": True}})({"nested": {"item": [True]}}))

    def test_field_quantifiers(self):
        terms = ["*alpha*", "*beta*", "?gamma$"]
        for operation, want in (("all(text)", [3]), ("of(text, 2)", [2, 3]), ("of(text, 0)", [0])):
            check = compile_tau({operation: terms})
            strings = ["none", "alpha", "alpha gamma", "alpha beta gamma"]
            self.assertEqual([i for i, value in enumerate(strings) if check({"text": value})], want)
        self.assertTrue(compile_tau({"condition": "of(x, 1)", "x": {"N": 2}})({"N": 2}))

    def test_invalid(self):
        for body in ({"all(text)": ["x", 1]}, {"int(a)": {"nested": 2}}, {"of(x)": ["a"]},
                     {"condition": "unknown"}, {"condition": "int(N) >= 2 trailing"}):
            with self.assertRaises(Unsupported):
                compile_tau(body)

    def test_xml_paths(self):
        root = Node("Event", children=[
            Node("System", children=[Node("EventID", children=["42"])]),
            Node("UserData", children=[
                Node("RuleAndFileData", children=[Node("FullFilePath", children=["first"])]),
                Node("Other", children=[Node("FullFilePath", children=["second"])])])])
        data = to_event(root)
        assert data is not None
        current = dict(row(1), data=data)
        prefix = "Event.UserData.RuleAndFileData.FullFilePath"
        self.assertTrue(list(pack_for({prefix: "first"}).match([current])))
        self.assertFalse(list(pack_for({prefix: "second"}).match([current])))
        self.assertFalse(list(pack_for({"Event.EventData.FullFilePath": "first"}).match([current])))

    def test_event_id_index_and_precedence(self):
        a = {"Event.System.EventID": 1}
        b = {"Event.System.EventID": 2}
        f = {"condition": "A or B", "A": a, "B": b}
        self.assertEqual(required_event_ids(f), {"1", "2"})
        self.assertEqual(len(list(pack_for(f).match([row(1, 1), row(2, 2), row(3, 3)]))), 2)
        f.update(condition="A and B or C", C={"Event.EventData.Text": "y"})
        self.assertEqual(required_event_ids(f), {"1"})
        self.assertFalse(list(pack_for(f).match([row(1, 3, Text="y")])))
        f.update(condition="(A and B) or C")
        self.assertFalse(required_event_ids(f))
        self.assertTrue(list(pack_for(f).match([row(1, 3, Text="y")])))
