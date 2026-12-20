import sqlite3
from contextlib import closing
from unittest import TestCase

from analizator.detect.evtx_rules import Pack
from analizator.detect.sigma_rule import Unsupported
from analizator.detect.zircolite_rules import Parser
from tests.test_windows_rule_compatibility import row
from tests.test_zircolite_plan import plan

HEADER = "SELECT * FROM logs WHERE "


class Coverage(TestCase):
    def test_literal_regex_plan(self):
        doc = plan()
        doc["correlation_plan"]["prepare"][0]["select"] += " AND IpAddress REGEXP '[^$]$'"
        pack = Pack()
        pack.add(doc, "check")
        self.assertFalse(pack.skipped)
        rows = [row(1, ip="x$"), row(2, ip="x$"), row(3), row(4)]
        hit, = pack.match(rows)
        self.assertEqual(hit.data["artifact_ids"], [3, 4])

    def test_reject_unbounded_or_dynamic_plan_patterns(self):
        for value in ("IpAddress", "'(a+)+$'", "'['", "'a{2,}'", "'a.*b'", "'a|b'", "'a?'"):
            with self.subTest(value=value):
                doc = plan()
                doc["correlation_plan"]["prepare"][0]["select"] += " AND IpAddress REGEXP " + value
                pack = Pack()
                pack.add(doc, "check")
                self.assertIn("check", pack.skipped)

    def test_field_reference(self):
        ref = r"REPLACE(REPLACE(REPLACE(OriginalFileName, '\', '\\'), '%', '\%'), '_', '\_')"
        sql = "Image LIKE '%' || " + ref + r" ESCAPE '\'"
        match = Parser(HEADER + sql).compile()
        self.assertTrue(match({"image": "dir/EX_%.exe", "originalfilename": "ex_%.exe"}))
        self.assertFalse(match({"image": "dir/exAB.exe", "originalfilename": "ex_%.exe"}))
        self.assertIsNone(match({"image": "dir/exAB.exe"}))
        with self.assertRaises(Unsupported):
            Parser(HEADER + sql.replace("REPLACE", "OTHER")).compile()

    def test_quoted_fields(self):
        pack = Pack()
        pack.add({"title": "ecs", "rule": [HEADER + "`process.name`='a.exe' AND "
                                           "`process.parent.command_line` LIKE '%run%'"]}, "ex")
        rows = [row(1, Image=r"C:\Tools\a.exe", ParentCommandLine="run"),
                row(2, Image=r"C:\Tools\a.exe", ParentCommandLine="run", **{"process.name": "b.exe"})]
        self.assertEqual([x.data["artifact_id"] for x in pack.match(rows)], [1])

    def test_long_list(self):
        sql = " OR ".join(f"Name='item{n}'" for n in range(150))
        self.assertTrue(Parser(HEADER + sql).compile()({"name": "item149"}))
        with self.assertRaises(Unsupported):
            Parser(HEADER + " OR ".join(["a=1"] * 600))

    def test_index_only_for_required_positive_ids(self):
        for condition, expected in [
            ("EventID IN (1, 2) AND EventID=2", {"2"}),
            ("(EventID=1 AND User='a') OR EventID=2", {"1", "2"}),
            ("EventID=1 OR User='a'", set()),
            ("NOT EventID=1", set()),
            ("EventID NOT IN (1,2)", set()),
            ("COALESCE((EventID=1),1)", set()),
        ]:
            with self.subTest(condition=condition):
                parser = Parser(HEADER + condition)
                parser.compile()
                self.assertEqual(parser.event_ids, expected)

    def test_alternative_queries(self):
        pack = Pack()
        pack.add({"title": "general", "rule": [HEADER + "EventID=2", HEADER + "Name='z'"]}, "gen")
        pack.add({"title": "index", "rule": [HEADER + "EventID=2", HEADER + "EventID=3"]}, "idx")
        self.assertEqual(len(pack.general), 1)
        self.assertEqual(set(pack.indexed), {"2", "3"})
        rows = [row(1, 1, Name="z"), row(2, 2), row(3, 3)]
        self.assertEqual(sorted(x.data["artifact_id"] for x in pack.match(rows)), [1, 2, 2, 3])

    def test_large_literal_groups(self):
        terms = [f"Name LIKE '%item{i:04d}%' ESCAPE '\\'" for i in range(600)]
        terms += ["Name LIKE '%🧑🏾‍💻%'", "Name LIKE '%a.b%'", "Name LIKE '%it''s%'"]
        group = "(" + " OR ".join(terms) + ")"
        parser = Parser(HEADER + "EventID=1 AND " + group)
        match = parser.compile()
        self.assertEqual(parser.event_ids, {"1"})
        self.assertEqual(parser.columns, {"eventid", "name"})
        for value in ("ITEM0599", "x🧑🏾‍💻y", "a.b", "it's"):
            self.assertTrue(match({"eventid": 1, "name": value}))
            self.assertFalse(match({"eventid": 2, "name": value}))
        self.assertFalse(match({"eventid": 1, "name": "aab"}))
        self.assertIsNone(match({"eventid": 1}))
        self.assertIsNone(Parser(HEADER + "NOT " + group).compile()({}))
        for invalid in (group[:-1], group + "; SELECT 1", group.replace("item0000", "item_000")):
            with self.assertRaises(Unsupported):
                Parser(HEADER + invalid).compile()

    def test_glob_against_sqlite(self):
        with closing(sqlite3.connect(":memory:")) as db:
            for pattern in ("*Ab?", "[A-Z]*", "[^A-Z]*", "[[][*][?]", "[]a]*", "*", "?",
                            "*[ał]*", "a_b%", "*'*", "a*b*c", ""):
                for op in ("GLOB", "NOT GLOB"):
                    literal = pattern.replace("'", "''")
                    match = Parser(HEADER + f"Name {op} '{literal}'").compile()
                    for value in (None, "", "AbC", "abc", "[*?", "a_b%", "ł", "a'b", "]", "😀", "a\nbc", "a\0bc"):
                        with self.subTest(pattern=pattern, value=value, op=op):
                            expected, = db.execute(f"SELECT ? {op} ?", (value, pattern)).fetchone()
                            result = match({"name": value})
                            self.assertIs(result, None if expected is None else bool(expected))

    def test_glob_reject_unsupported_and_preserve_index(self):
        parser = Parser(HEADER + "EventID=1 AND Name NOT GLOB '*ABC'")
        match = parser.compile()
        self.assertEqual(parser.event_ids, {"1"})
        self.assertTrue(match({"eventid": 1, "name": "abc"}))
        self.assertIsNone(match({"eventid": 1}))
        for expression in ("OtherField", "'[a-z0-9]'", "'[!x]'", "'[x'", "'*' ESCAPE 'x'"):
            with self.assertRaises(Unsupported):
                Parser(HEADER + "Name GLOB " + expression).compile()
