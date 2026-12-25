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
    def test_literal_stars_and_quotes(self):
        for pattern, hit, miss in [
            ("a*b", "a*b", "axb"), ("*a*b*", "xa*by", "xaby"),
            ("**bar", "foo*bar", "foobar"), ("foo**", "foo*bar", "foobar"),
            ('i"*Foo*"', "*FOO*", "foo"), ("i'initial'", "INITIAL", "nitial"),
            ("'iTest'", "iTest", "test"),
        ]:
            with self.subTest(pattern=pattern):
                check = compile_tau({"Text": pattern})
                self.assertTrue(check({"Text": hit}))
                self.assertFalse(check({"Text": miss}))

    def test_ascii_insensitive_search(self):
        # Tau lowercases the pattern, then searches with ASCII case insensitivity.
        for pattern in ("iStraße", "iStraße*", "i*Straße", "i*Straße*"):
            with self.subTest(pattern=pattern):
                check = compile_tau({"Text": pattern})
                self.assertTrue(check({"Text": "STRAßE"}))
                self.assertFalse(check({"Text": "STRASSE"}))
        check = compile_tau({"Text": "iŁÓDŹ"})
        self.assertTrue(check({"Text": "łóDź"}))
        self.assertFalse(check({"Text": "ŁÓDŹ"}))
        self.assertTrue(compile_tau({"Text": "i?^łódź$"})({"Text": "ŁÓDŹ"}))

    def test_evtx_literal_list(self):
        pack = pack_for({"Event.EventData.Name": ["i*straße*", "x*y"]})
        self.assertFalse(pack.skipped)
        rows = [row(i, Name=x) for i, x in enumerate(["STRASSE", "aStraßeb", "x*y", "xy"], 1)]
        self.assertEqual([hit.data["artifact_id"] for hit in pack.match(rows)], [2, 3])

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


class NestedTau(TestCase):
    def test_same_object_and_alternatives(self):
        check = compile_tau({"items": [{"name": "a", "code": 2}, {"name": "b", "code": 3}]})
        self.assertTrue(check({"items": {"name": "a", "code": 2}}))
        self.assertTrue(check({"items": [None, {"name": "b", "code": 3}]}))
        self.assertFalse(check({"items": [{"name": "a", "code": 3}, {"name": "b", "code": 2}]}))
        self.assertFalse(check({"items": []}))
        self.assertFalse(check({}))

    def test_nested_missing_and_array(self):
        check = compile_tau({"condition": "not A", "A": {"group": {"key": "value"}}})
        self.assertFalse(check({}))
        self.assertFalse(check({"group": {}}))
        self.assertTrue(check({"group": []}))
        self.assertFalse(check({"group": [{"key": "value"}]}))

    def test_flat_and_structured_evtx(self):
        check = compile_tau({"Event": {"EventData": {"Item": {"A": 1, "B": 2}}}}, evtx=True)
        self.assertTrue(check({"Event.EventData.Item.A": 1, "Event.EventData.Item.B": 2}))
        self.assertTrue(check({"Event.EventData.Item": [{"A": 1, "B": 2}]}))
        self.assertFalse(check({"Event.EventData.Item": [{"A": 1}, {"B": 2}]}))
        pack = pack_for({"Event": {"System": [{"EventID": 1}, {"EventID": 2}]}})
        self.assertEqual(len(list(pack.match([row(1, 1), row(2, 2), row(3, 3)]))), 2)

    def test_literal_before_cast(self):
        for op, expected in [("<", [4]), ("<=", [3, 4]), ("==", [3]), (">=", [2, 3]), (">", [2])]:
            match = compile_tau({"condition": f"3 {op} int(N)"})
            self.assertEqual([n for n in (2, 3, 4) if match({"N": n})], expected)
        match = compile_tau({"condition": "-1.5 < flt(X) and 2 >= int(Y)"})
        self.assertTrue(match({"X": "-1.4", "Y": 2}))
        self.assertFalse(match({"Y": 2}))
        for expression in ("1.5 > int(X)", "1 == str(X)", "1.5 < flt(X) trailing"):
            with self.assertRaises(Unsupported):
                compile_tau({"condition": expression})


class TauCastTests(TestCase):
    def test_string_cast_display(self):
        same = compile_tau({"condition": "str(X) == str(Y)"})
        for value, text in [(1.0, "1"), (-0.0, "-0"), (1e-7, "0.0000001"), (1e20, "1" + "0" * 20),
                            (5e-324, "0." + "0" * 323 + "5"), (True, "true"), (False, "false"),
                            (2**50 + 0.25, "1125899906842624.3"), (-(2**50 + 0.25), "-1125899906842624.3")]:
            with self.subTest(value=value):
                self.assertTrue(same({"X": value, "Y": text}))
                self.assertTrue(compile_tau({"str(N)": text})({"N": value}))
                self.assertTrue(compile_tau({"str(N)": value})({"N": text}))
                self.assertFalse(same({"X": value, "Y": str(value)}))
        self.assertTrue(same({"X": 1.0, "Y": 1}))
        self.assertFalse(same({"X": "01", "Y": 1}))

    def test_string_cast_literal_types(self):
        check = compile_tau({"str(N)": [1.0, True]})
        for value in ("01", "+1", "1.0", "TRUE", "True", "1e0"):
            self.assertFalse(check({"N": value}), value)
        self.assertTrue(check({"N": ["other", 1.0]}))
        self.assertTrue(check({"N": "true"}))
        for pattern in (">1", "<=2", "=1.0"):
            with self.assertRaises(Unsupported):
                compile_tau({"str(N)": pattern})
        self.assertTrue(compile_tau({"str(N)": "'>1'"})({"N": ">1"}))

    def test_evtx_string_cast(self):
        pack = pack_for({"str(Event.EventData.N)": 1.0})
        self.assertFalse(pack.skipped)
        rows = [row(i, N=v) for i, v in enumerate(["1", "1.0", "01", 1.0, None], 1)]
        self.assertEqual([x.data["artifact_id"] for x in pack.match(rows)], [1, 4])

    def test_float_field_exponents(self):
        for number in (1e-7, -2.5e-14, 1e20, 5e-324):
            with self.subTest(number=number):
                cast = compile_tau({"flt(N)": number})
                self.assertTrue(cast({"N": str(number)}))
                self.assertTrue(cast({"N": number}))
                self.assertFalse(cast({"N": 0.0}))
                plain = compile_tau({"N": number})
                self.assertTrue(plain({"N": number}))
                self.assertFalse(plain({"N": str(number)}))

    def test_float_comparison_patterns(self):
        values = ["-1e-9", "0", "1e-7", "2e-7", "1E+25"]
        for pattern, expected in [("<1.0e-7", [0, 1]), ("<=0.0000001", [0, 1, 2]),
                                  ("=1.0E-7", [2]), (">=1.0e-7", [2, 3, 4]),
                                  (">0.0000001", [3, 4]), (">1.0e+20", [4])]:
            with self.subTest(pattern=pattern):
                check = compile_tau({"flt(N)": pattern})
                self.assertEqual([i for i, n in enumerate(values) if check({"N": n})], expected)
        self.assertFalse(compile_tau({"flt(N)": ">1"})({"N": "2.0"}))
        self.assertFalse(compile_tau({"N": ">1"})({"N": 2.0}))
        with self.assertRaises(Unsupported):
            compile_tau({"flt(N)": ">1.0e500"})
        self.assertFalse(compile_tau({"N": 1.0})({"N": 1}))
        self.assertFalse(compile_tau({"N": ">1.0"})({"N": "2.0"}))

    def test_evtx_float_negation(self):
        pack = pack_for({"condition": "not tiny", "tiny": {"flt(Event.EventData.N)": 1e-7}})
        self.assertFalse(pack.skipped)
        rows = [row(1), row(2, N="bad"), row(3, N="1E-7"), row(4, N="0.0")]
        self.assertEqual([h.data["artifact_id"] for h in pack.match(rows)], [2, 4])

    def test_rounding_and_i64_limits(self):
        for value, expected in [(0.49999999999999994, 0), (0.5, 1), (-0.5, -1), (2.5, 3),
                                (-2.5, -3), (2.9, 3), (1e30, 2**63 - 1), (-1e30, -(2**63))]:
            with self.subTest(value=value):
                for body in ({"int(N)": expected}, {"condition": f"int(N) == {expected}"},
                             {"condition": f"{expected} == int(N)"}):
                    self.assertTrue(compile_tau(body)({"N": value}))
        self.assertFalse(compile_tau({"int(N)": 3})({"N": "2.5"}))
        self.assertTrue(compile_tau({"int(N)": True})({"N": "1"}))

    def test_invalid_is_false_and_missing_is_unknown(self):
        compare = compile_tau({"condition": "not (int(X) == int(Y))"})
        self.assertFalse(compare({"Y": "bad"}))
        self.assertTrue(compare({"X": "bad"}))
        self.assertFalse(compare({"X": 1}))
        self.assertTrue(compare({"X": 1, "Y": None}))
        self.assertFalse(compare({"X": 1, "Y": 0.5}))
        check = compile_tau({"condition": "not A", "A": {"flt(N)": 1.0}})
        self.assertFalse(check({}))
        for invalid in (" 1", "1_0e-1", "１", None, "bad"):
            self.assertTrue(check({"N": invalid}))
        self.assertFalse(check({"N": "1e0"}))

    def test_evtx_numeric_negation(self):
        pack = pack_for({"condition": "not (int(Event.EventData.N) == 1)"})
        events = [row(1), row(2, N="bad"), row(3, N="1"), row(4, N="2")]
        self.assertEqual([x.data["artifact_id"] for x in pack.match(events)], [2, 4])

    def test_incompatible_literals_and_nested_cast(self):
        for body in ({"condition": "flt(N) == 1"}, {"int(N)": 1.5},
                     {"condition": "A", "A": {"flt(foo)": {"bar": 1.0}}}):
            with self.assertRaises(Unsupported):
                compile_tau(body)


def test_tau_distinguishes_absent_and_explicit_empty_security_user_id():
    def event(record_id, security):
        root = Node("Event", children=[Node("System", children=[
            Node("EventID", children=[4624]), Node("EventRecordID", children=[record_id]), *security,
        ])])
        return {**row(record_id), "data": to_event(root)}

    rows = [event(1, []), event(2, [Node("Security")]),
            event(3, [Node("Security", {"UserID": ""})]),
            event(4, [Node("Security", {"UserID": "S-1-5-18"})])]
    pack = pack_for({"Event.System.EventID": 4624, "Event.System.Security_attributes.UserID": ""})
    assert [a.data["record_id"] for a in pack.match(rows)] == [3]
    assert rows[0]["data"]["user_sid"] == rows[2]["data"]["user_sid"] == ""
    positive = pack_for({"Event.System.Security_attributes.UserID": "S-1-5-18"})
    assert [a.data["record_id"] for a in positive.match(rows)] == [4]
