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


class CidrCoverage(TestCase):
    def test_exact_networks(self):
        for network, guard, inside, outside in [
            ("192.0.2.128/25", "IpAddress LIKE '192.0.2.%'", "192.0.2.255", "192.0.2.127"),
            ("2001:db8::/32", "(IpAddress LIKE '2001:%')", "2001:DB8::1", "2001:db9::1"),
            ("fe80::/16", "(IpAddress COLLATE NOCASE BETWEEN 'fe80:' AND 'fe80;')", "FE80::1", "fe80;"),
            ("::1/128", "instr(IpAddress, ':')", "::1", "::2"),
        ]:
            with self.subTest(network=network):
                exact = f"sigma_cidr_contains(IpAddress, '{network}')"
                sql = f"CASE WHEN {guard} THEN {exact} ELSE 0 END"
                if not guard.startswith("instr"):
                    sql = f"({guard} AND {sql})"
                pack = Pack()
                pack.add({"title": "ip", "schema_version": 4, "required_sql_functions": ["sigma_cidr_contains"],
                          "rule": [HEADER + "EventID=4625 AND " + sql]}, "ip")
                self.assertFalse(pack.skipped)
                events = [row(i, ip=v) for i, v in enumerate([inside, outside, None, "invalid", "192.0.2.999"], 1)]
                self.assertEqual([x.data["artifact_id"] for x in pack.match(events)], [1])

    def test_host_and_missing(self):
        host = Parser(HEADER + "(IpAddress IS '192.0.2.1' AND IpAddress COLLATE BINARY IS '192.0.2.1')").compile()
        self.assertTrue(host({"ipaddress": "192.0.2.1"}))
        self.assertFalse(host({}))
        self.assertFalse(host({"ipaddress": "192.0.2.1 "}))
        wide = Parser(HEADER + "sigma_cidr_contains(IpAddress, '0.0.0.0/0')").compile()
        self.assertTrue(wide({"ipaddress": "0.0.0.0"}))
        self.assertFalse(wide({"ipaddress": "::1"}))
        self.assertFalse(wide({}))

    def test_schema_validation(self):
        for version, functions in [(2, []), (4, []), (4, ["other"]), (5, ["sigma_cidr_contains"])]:
            pack = Pack()
            pack.add({"title": "bad", "schema_version": version, "required_sql_functions": functions,
                      "rule": [HEADER + "sigma_cidr_contains(IpAddress, '10.0.0.0/8')"]}, "bad")
            self.assertIn("bad", pack.skipped)
        for sql in ("sigma_cidr_contains(IpAddress, Other)", "CASE WHEN EventID=1 THEN 1 ELSE 0 END"):
            with self.assertRaises(Unsupported):
                Parser(HEADER + sql).compile()

    def test_plan_cidr_permission(self):
        doc = plan()
        spec = doc["correlation_plan"]
        spec["prepare"][0]["select"] += " AND sigma_cidr_contains(IpAddress, '192.0.2.0/24')"
        pack = Pack()
        pack.add(doc, "denied")
        self.assertIn("denied", pack.skipped)
        doc.update(schema_version=4, required_sql_functions=["sigma_cidr_contains"])
        pack.add(doc, "mismatch")
        self.assertIn("mismatch", pack.skipped)
        spec.update(version=4, required_sql_functions=["sigma_cidr_contains"])
        pack.add(doc, "allowed")
        self.assertNotIn("allowed", pack.skipped)
        hit, = pack.match([row(i, ip="192.0.2.1" if i < 3 else "192.0.3.1") for i in range(1, 5)])
        self.assertEqual(hit.data["artifact_ids"], [1, 2])


class TimeParts(TestCase):
    def test_calendar_and_offset(self):
        for fmt, expected in [("%M", 45), ("%H", 22), ("%d", 31), ("%W", 52), ("%m", 12), ("%Y", 2023)]:
            with self.subTest(fmt=fmt):
                match = Parser(HEADER + f"CAST(strftime('{fmt}', SystemTime) AS INTEGER)={expected}").compile()
                self.assertTrue(match({"systemtime": "2024-01-01T00:45:00+02:00"}))
                self.assertFalse(match({"systemtime": "2024-01-01T00:00:00Z"}))
                for bad in (None, "now", "2024-13-40", ""):
                    self.assertIsNone(match({"systemtime": bad}))

    def test_iso_week_and_week_zero(self):
        sql = "(1 + (CAST(strftime('%j', ts, '-3 days', 'weekday 4') AS INTEGER) - 1) / 7)"
        week53 = Parser(HEADER + sql + "=53").compile()
        week0 = Parser(HEADER + "CAST(strftime('%W', ts) AS INTEGER)=0").compile()
        self.assertTrue(week53({"ts": "2021-01-01"}))
        self.assertTrue(week0({"ts": "2021-01-01"}))
        self.assertFalse(week53({"ts": "2021-01-04"}))
        self.assertIsNone(week53({}))

    def test_evtx_clock_and_index(self):
        pack = Pack()
        query = HEADER + "EventID=4625 AND CAST(strftime('%H', SystemTime) AS INTEGER)>=12"
        pack.add({"title": "clock", "rule": [query]}, "clock")
        self.assertEqual(set(pack.indexed), {"4625"})
        events = [row(1), row(43200), row(43201, 4624), dict(row(43202), timestamp_ns=None)]
        self.assertEqual([x.data["artifact_id"] for x in pack.match(events)], [43200])
        self.assertIsNone(pack.clock.db)
        with closing(pack.match(events)) as matches:
            next(matches)
            self.assertIsNotNone(pack.clock.db)
        self.assertIsNone(pack.clock.db)

    def test_reject_arbitrary_expressions(self):
        for part in ("'%s', ts", "'%j', ts", "'%H', ts, 'localtime'", "'%H', random()", "'%H', 'now'"):
            with self.assertRaises(Unsupported):
                Parser(HEADER + f"CAST(strftime({part}) AS INTEGER)=1").compile()
