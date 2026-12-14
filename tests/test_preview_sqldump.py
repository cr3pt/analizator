import sqlite3

from analizator.preview import sqldump
from analizator.preview.sqldump_dialect import mysql_strings, statements
from tests.test_preview import preview

MYSQL = b"""-- MySQL dump 10.13  Distrib 8.0.36
/*!40101 SET NAMES utf8mb4 */;
DROP TABLE IF EXISTS `users`;
CREATE TABLE `users` (
  `id` int(11) unsigned NOT NULL AUTO_INCREMENT,
  `name` varchar(255) CHARACTER SET utf8mb4 COLLATE utf8mb4_bin NOT NULL COMMENT 'user''s name',
  `ts` timestamp NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
  PRIMARY KEY (`id`),
  UNIQUE KEY `name_idx` (`name`),
  KEY `ts_idx` (`ts`)
) ENGINE=InnoDB AUTO_INCREMENT=3 DEFAULT CHARSET=utf8mb4;
LOCK TABLES `users` WRITE;
INSERT INTO `users` VALUES (1,'it\\'s','2026-01-01 00:00:00'),(2,'a\\\\b;\\nc',NULL);
UNLOCK TABLES;
"""
PG = b"""-- PostgreSQL database dump
SET statement_timeout = 0;
CREATE TABLE public.logins (id integer NOT NULL, who text, at timestamp without time zone);
COPY public.logins (id, who, at) FROM stdin;
1\troot\t2026-12-01 10:00:00
2\t\\N\t2026-12-02 11:00:00
3\ttab\\there\t\\N
\\.
"""
HOSTILE = b"""CREATE TABLE t (a);
INSERT INTO t VALUES (1);
ATTACH DATABASE '/etc/passwd' AS x;
PRAGMA writable_schema = 1;
CREATE TRIGGER tr AFTER INSERT ON t BEGIN DELETE FROM t; END;
CREATE VIRTUAL TABLE f USING fts5(a);
SELECT load_extension('/tmp/evil.so');
INSERT INTO t VALUES (2);
"""


def rows(p, table):
    return [b for b in p.blocks if b.get("title") == f"Table: {table}"][0]["rows"]


def props(p):
    return dict(map(tuple, p.blocks[0]["items"]))


def test_sqlite_dump_round_trip():
    con = sqlite3.connect(":memory:")
    con.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT, raw BLOB)")
    con.execute("INSERT INTO notes VALUES (1, 'zażółć; -- nie komentarz', x'00ff')")
    con.execute("CREATE VIEW v AS SELECT body FROM notes")
    dump = "\n".join(con.iterdump()).encode()
    p = preview(dump, "backup.sql")
    assert p.plugin == "sqldump" and props(p)["statements failed"] == 0
    assert rows(p, "notes") == [[1, 1, "zażółć; -- nie komentarz", "<2 bytes> 00ff"]]
    assert [b for b in p.blocks if b.get("title") == "Tables"][0]["rows"] == [["notes", 1], ["v", 1]]


def test_mysql_dump_adapted():
    p = preview(MYSQL, "shop.sql")
    assert props(p)["dialect (guessed)"] == "mysql" and props(p)["statements failed"] == 0
    assert [r[2] for r in rows(p, "users")] == ["it's", "a\\b;\\u000ac"]
    assert mysql_strings("'a\\'b\\\\' || \"x\\\\\"") == "'a''b\\' || \"x\\\\\""


def test_postgres_copy_rows():
    p = preview(PG, "pg.sql")
    assert props(p)["dialect (guessed)"] == "postgresql"
    assert rows(p, "logins") == [[1, 1, "root", "2026-12-01 10:00:00"], [2, 2, None, "2026-12-02 11:00:00"],
                                 [3, 3, "tab\\u0009here", None]]
    failed = [b for b in p.blocks if b.get("title") == "Statements not loaded"][0]["rows"]
    assert [r[0] for r in failed] == [2]  # SET: not SQLite, listed with its line


def test_hostile_statements_are_refused():
    p = preview(HOSTILE, "x.sql")
    assert rows(p, "t") == [[1, 1], [2, 2]]
    failed = {r[1].split()[0] for r in [b for b in p.blocks if b.get("title") == "Statements not loaded"][0]["rows"]}
    assert failed == {"ATTACH", "PRAGMA", "CREATE", "SELECT"}
    q = preview(HOSTILE, "x.sql")
    assert "Schema (SQL, not executed)" in [b.get("title") for b in q.blocks]


def test_probe_and_splitting():
    assert sqldump.probe(b"CREATE TABLE a (b);", "a.sql") == 90
    assert sqldump.probe(b"hello", "a.sql") == 40 and sqldump.probe(b"hello", "a.txt") == 0
    assert sqldump.probe(b"SQLite format 3\x00", "a.sql") == 0
    dialect, items = statements("-- c\nCREATE TABLE a (b);\nINSERT INTO a VALUES ('x;\ny');\nINSERT INTO a")
    got = list(items)
    assert dialect == "sqlite" and [s.line for s in got] == [2, 3, 5] and got[1].sql.endswith("y');")


def test_garbage_and_load_budget(monkeypatch):
    monkeypatch.setattr(sqldump, "LOAD_STEPS", 1000)
    big = (b"CREATE TABLE a (b);\nINSERT INTO a WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c)"
           b" SELECT x FROM c;\n")
    p = preview(big, "a.sql")
    assert p.blocks[-1]["type"] == "error" and "too large" in p.blocks[-1]["message"]
