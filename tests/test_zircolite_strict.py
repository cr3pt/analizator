import re
import sqlite3
from contextlib import closing
from unittest import TestCase

from analizator.detect.evtx_rules import Pack
from analizator.detect.zircolite_rules import ColumnNames, event_columns
from analizator.detect.zircolite_strict import register, unicode_like
from tests.test_windows_rule_compatibility import row
from tests.test_zircolite_plan import FULLTEXT, plan


def rule(predicate, *functions):
    return {"title": "strict", "schema_version": 5, "required_sql_functions": list(functions),
            "rule": ["SELECT * FROM logs WHERE " + predicate]}


def strict_plan(*functions):
    doc = plan()
    doc.update(schema_version=5, required_sql_functions=list(functions))
    doc["correlation_plan"].update(version=5, required_sql_functions=list(functions))
    return doc


class StrictTests(TestCase):
    def ids(self, predicate, *functions):
        pack = Pack()
        pack.add(rule(predicate, *functions), "test")
        self.assertFalse(pack.skipped)
        rows = [row(i, Name=n, Pattern=p) for i, (n, p) in enumerate([
            ("café", "CAFÉ"), ("Straße", "STRASSE"), ("a_b!", "_B"), ("aXb?", "_"),
            (None, None), ("", None), (445, "445")], 1)]
        return [hit.data["artifact_id"] for hit in pack.match(rows)]

    def test_column_names_reuse_only_identifiers(self):
        names = ColumnNames()
        first = {"EventID": 1, "EVENTID": 99, "Name": "a", "NAME": "b",
                 "Image": r"C:\old.exe", "Process.Name": "explicit"}
        second = {"EventID": 2, "NAME": "c", "Name": "d", "Image": r"C:\new.exe"}
        a = event_columns(first, names=names)
        b = event_columns(second, names=names)
        self.assertEqual((a["eventid"], a["name"], a["process.name"]), (1, "b", "explicit"))
        self.assertEqual((b["eventid"], b["name"], b["process.name"]), (2, "d", "new.exe"))
        self.assertNotIn("process.name", event_columns(second, names=names, ecs=False))

    def test_uncached_columns_keep_sqlite_case_and_values(self):
        names = ColumnNames()
        long_key = "A" * 129
        self.assertEqual(event_columns({long_key: 42}, names=names)[long_key.lower()], 42)
        self.assertFalse(names)
        fields = {f"K{i}": i for i in range(300)}
        fields.update({"ClÉ": None, "Clé": "ok"})
        result = event_columns(fields, names=names)
        self.assertEqual(len(names), 256)
        self.assertEqual(result["k299"], 299)
        self.assertIsNone(result["clÉ"])
        self.assertEqual(result["clé"], "ok")

    def test_sqlite_identifier_case(self):
        # SQLite folds ASCII letters in identifiers, independently of value collations.
        rows = [("one", "two"), ("two", "one"), ("one", "one")]
        with closing(sqlite3.connect(":memory:")) as db:
            register(db)
            db.execute('CREATE TABLE logs ("ClÉ" TEXT, "Clé" TEXT)')
            db.executemany("INSERT INTO logs VALUES (?, ?)", rows)
            for column in ('"cLÉ"', "`CLé`", "ClÉ"):
                predicate = (f"CASE WHEN typeof({column})='text' THEN sigma_unicode_like({column}, 'one') "
                             f"ELSE {column} LIKE 'one' ESCAPE '\\' END")
                expected = [n for n, in db.execute("SELECT rowid FROM logs WHERE " + predicate)]
                pack = Pack()
                pack.add(rule(predicate, "sigma_unicode_like"), "test")
                self.assertFalse(pack.skipped)
                events = [row(i, **{"ClÉ": a, "Clé": b}) for i, (a, b) in enumerate(rows, 1)]
                self.assertEqual([hit.data["artifact_id"] for hit in pack.match(events)], expected, column)

    def test_unicode_case(self):
        for pattern, expected in [("CAFÉ", [1]), ("STRASSE", [2]), ("%RAß%", [2]), ("Stra_e", [2]),
                                  ("Stra__e", []), ("stras%", []), (r"A\_B_", [3]), ("445", [7])]:
            predicate = (f"CASE WHEN typeof(Name)='text' THEN sigma_unicode_like(Name, '{pattern}') "
                         f"ELSE Name LIKE '{pattern}' ESCAPE '\\' END")
            self.assertEqual(self.ids(predicate, "sigma_unicode_like"), expected)
        self.assertFalse(unicode_like("abc", "abc\\"))
        self.assertIsNone(unicode_like(None, "%"))

    def test_unicode_references(self):
        equal = ("CASE WHEN typeof(Name)='text' AND typeof(Pattern)='text' THEN "
                 "sigma_casefold(Name)=sigma_casefold(Pattern) ELSE Name=Pattern END")
        self.assertEqual(self.ids(equal, "sigma_casefold"), [1, 2, 7])
        ref = r"REPLACE(REPLACE(REPLACE(Pattern, '\', '\\'), '%', '\%'), '_', '\_')"
        pattern = f"'%' || {ref} || '%'"
        contains = (f"CASE WHEN typeof(Name)='text' THEN sigma_unicode_like(Name, {pattern}) "
                    f"ELSE Name LIKE {pattern} ESCAPE '\\' END")
        self.assertEqual(self.ids(contains, "sigma_unicode_like"), [1, 2, 3, 7])

    def test_fulltext_and_missing_capture(self):
        pack = Pack()
        doc = rule("sigma_unicode_like(`_sigma_fulltext`, '%STRASSE%')", "sigma_unicode_like")
        pack.add(doc, "missing")
        pack.add(dict(doc, fulltext=FULLTEXT), "ok")
        self.assertEqual(set(pack.skipped), {"missing"})
        event = row(1)
        event["data"]["source_values_v1"] = "Die Straße"
        hit, = pack.match([event, row(2)])
        self.assertEqual(hit.data["artifact_id"], 1)
        self.assertEqual(pack.incomplete["ok"], 1)

    def test_contract(self):
        sql = "Name REGEXP 'a'"
        for doc in (rule(sql), rule(sql, "unknown"), rule(sql, "regexp", "regexp"),
                    rule(sql, "sigma_unicode_like"), dict(rule(sql, "regexp"), presence=[{}]),
                    dict(rule(sql, "regexp"), schema_version=6)):
            pack = Pack()
            pack.add(doc, "bad")
            self.assertIn("bad", pack.skipped)
        self.assertEqual(self.ids("Name REGEXP 'Stra'", "regexp"), [2])

    def test_plan_permissions_and_grouping(self):
        pack = Pack()
        for name, functions in [("good", ["sigma_casefold"]), ("bad", ["sigma_numeric_cmp"]),
                                ("mismatch", ["sigma_casefold"])]:
            doc = strict_plan(*functions)
            spec = doc["correlation_plan"]
            if name == "mismatch":
                spec["required_sql_functions"] = ["regexp"]
            spec["prepare"][0]["select"] = "SELECT row_id AS id, sigma_casefold(IpAddress) AS ip FROM logs"
            pack.add(doc, name)
        self.assertEqual(set(pack.skipped), {"bad", "mismatch"})
        hit, = pack.match([row(1, ip="Straße"), row(2, ip="STRASSE")])
        self.assertEqual(hit.data["artifact_ids"], [1, 2])

    def test_plan_regexp_sqlite_values(self):
        # pySigma SQLite test_strict_runtime.py, REAL spelling depends on SQLite.
        with closing(sqlite3.connect(":memory:")) as db:
            text, = db.execute("SELECT CAST(1e20 AS TEXT)").fetchone()
        for expression, pattern, expected in [
            ("CAST(IpAddress AS REAL)", "^" + re.escape(text) + "$", True),
            ("CAST(IpAddress AS BLOB)", "^1e20$", True),
            ("CAST(IpAddress AS BLOB)", "^b", False),
            ("X'00616263FF'", "^.abc$", False),
            ("X'00616263FF'", "^.abc.$", True),
        ]:
            with self.subTest(expression=expression, pattern=pattern):
                doc = strict_plan("regexp")
                doc["correlation_plan"]["prepare"][0]["select"] = (
                    f"SELECT row_id AS id, IpAddress AS ip FROM logs WHERE {expression} REGEXP '{pattern}'"
                )
                pack = Pack()
                pack.add(doc, "regex")
                self.assertFalse(pack.skipped)
                hits = list(pack.match([row(1, ip="1e20"), row(2, ip="1e20")]))
                self.assertEqual([h.data["artifact_ids"] for h in hits], [[1, 2]] if expected else [])

    def test_exact_plan(self):
        doc = strict_plan("sigma_exact_sum", "sigma_numeric_cmp")
        spec = doc["correlation_plan"]
        spec["query"] = spec["query"].replace("COUNT(*) AS", "sigma_exact_sum(ip) AS").replace(
            "GROUP BY ip HAVING COUNT(*) >= 2", "HAVING sigma_numeric_cmp(sigma_exact_sum(ip), 9223372036854775807)>0")
        pack = Pack()
        pack.add(doc, "sum")
        self.assertFalse(pack.skipped)
        hit, = pack.match([row(1, ip=str(2**63 - 1)), row(2, ip="1")])
        self.assertEqual(hit.data["count"], str(2**63))

    def test_window_retraction(self):
        with closing(sqlite3.connect(":memory:")) as db:
            register(db)
            limit = 2**63 - 1
            db.execute("CREATE TABLE samples(n)")
            db.executemany("INSERT INTO samples VALUES (?)", [(i,) for i in [limit, 1, -1, 0.5, 1, 2]])
            rows = db.execute("SELECT sigma_exact_sum(n) OVER (ORDER BY rowid ROWS BETWEEN 1 PRECEDING "
                              "AND CURRENT ROW) FROM samples")
            self.assertEqual([r[0] for r in rows], [limit, str(limit + 1), 0, -0.5, 1.5, 3])
            self.assertEqual(db.execute("SELECT sigma_numeric_cmp('bad',1), sigma_exact_sum(NULL)").fetchone(),
                             (None, None))
