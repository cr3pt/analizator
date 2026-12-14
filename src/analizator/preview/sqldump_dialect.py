# FILE: src/analizator/preview/sqldump_dialect.py
"""Split a SQL dump into statements SQLite can run (T-051a), adapting MySQL and PostgreSQL dumps.

Pure text work, nothing is executed here. MySQL: table options, KEY lines, AUTO_INCREMENT,
COMMENT, CHARACTER SET/COLLATE dropped, backslash escapes in strings rewritten. PostgreSQL:
COPY ... FROM stdin blocks become parameterised INSERTs, the "public." schema prefix is dropped.
"""
import re
import sqlite3
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

MAX_STATEMENT = 16 << 20
MYSQL_ESC = {"0": "\x00", "b": "\b", "n": "\n", "r": "\r", "t": "\t", "Z": "\x1a"}
PG_ESC = {"b": "\b", "f": "\f", "n": "\n", "r": "\r", "t": "\t", "v": "\v"}
COPY = re.compile(r"^COPY\s+([\w.\"]+)\s*\(([^)]*)\)\s+FROM\s+stdin;\s*$", re.I)
MYSQL_TAIL = re.compile(r"\)\s*(ENGINE|TYPE|DEFAULT CHARSET|AUTO_INCREMENT|CHARSET|COLLATE|COMMENT|ROW_FORMAT)"
                        r"\b[^;]*;?\s*$", re.I)
MYSQL_KEY = re.compile(r",\s*\n\s*(?:UNIQUE |FULLTEXT |SPATIAL )?(?:KEY|INDEX)\s[^\n]*?(?=,?\s*\n)", re.I)
MYSQL_ONLY = re.compile(r"\s*(?:LOCK TABLES|UNLOCK TABLES|SET\s|USE\s)", re.I)
MYSQL_WORDS = re.compile(r"\s(?:AUTO_INCREMENT|unsigned|zerofill|CHARACTER SET \w+|COLLATE \w+|"
                         r"COMMENT\s+'(?:[^'\\]|\\.|'')*'|ON UPDATE CURRENT_TIMESTAMP(?:\(\))?)", re.I)


@dataclass(frozen=True, slots=True)
class Statement:
    line: int
    sql: str
    rows: list[tuple[Any, ...]] | None = None  # executemany parameters (COPY blocks)


def dialect_of(body: str) -> str:
    head = body[:65536]
    if "-- MySQL dump" in head or "-- MariaDB dump" in head or "ENGINE=" in head or "`" in head:
        return "mysql"
    if "PostgreSQL database dump" in head or re.search(r"^COPY .* FROM stdin;", head, re.M):
        return "postgresql"
    return "sqlite"


def mysql_strings(sql: str) -> str:
    """'it\\'s' -> 'it''s', '\\n' -> newline; text outside string literals is untouched."""
    if "\\" not in sql:
        return sql
    out, i, n, inside = [], 0, len(sql), False
    while i < n:
        c = sql[i]
        if inside and c == "\\" and i + 1 < n:
            nxt = sql[i + 1]
            out.append("''" if nxt == "'" else MYSQL_ESC.get(nxt, nxt))
            i += 2
            continue
        if c == "'":
            if inside and i + 1 < n and sql[i + 1] == "'":
                out.append("''")
                i += 2
                continue
            inside = not inside
        out.append(c)
        i += 1
    return "".join(out)


def adapt(sql: str, dialect: str) -> str:
    if dialect == "mysql":
        if re.match(r"\s*CREATE TABLE", sql, re.I):
            sql = MYSQL_KEY.sub("", MYSQL_TAIL.sub(");", sql))
            sql = MYSQL_WORDS.sub("", sql)
        return mysql_strings(sql)
    if dialect == "postgresql":
        return re.sub(r'\b(?:public|"public")\.', "", sql)
    return sql


def _pg_value(v: str) -> str | None:
    if v == "\\N":
        return None
    return re.sub(r"\\(.)", lambda m: PG_ESC.get(m.group(1), m.group(1)), v)


def _copy(m: re.Match[str], lines: Iterator[tuple[int, str]], start: int) -> Statement:
    table = re.sub(r'^(?:public|"public")\.', "", m.group(1))
    cols = [c.strip() for c in m.group(2).split(",")]
    rows: list[tuple[Any, ...]] = []
    for _n, raw in lines:
        if raw.rstrip("\r\n") == "\\.":
            break
        vals = [_pg_value(v) for v in raw.rstrip("\r\n").split("\t")]
        rows.append(tuple(vals[:len(cols)] + [None] * (len(cols) - len(vals))))
    marks = ", ".join("?" * len(cols))
    return Statement(start, f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({marks})", rows)


def _split(body: str, dialect: str) -> Iterator[Statement]:
    lines = enumerate(body.splitlines(keepends=True), 1)
    buf: list[str] = []
    size, start = 0, 0
    for n, line in lines:
        if not buf:
            if not line.strip() or line.lstrip().startswith("--"):
                continue
            m = COPY.match(line.strip()) if dialect == "postgresql" else None
            if m:
                yield _copy(m, lines, n)
                continue
            start = n
        buf.append(line)
        size += len(line)
        if size > MAX_STATEMENT:
            yield Statement(start, "SKIPPED: statement longer than 16 MiB")
            buf, size = [], 0
            continue
        if line.rstrip().endswith(";") and sqlite3.complete_statement(adapt("".join(buf), dialect)):
            sql = adapt("".join(buf), dialect).strip()
            buf, size = [], 0
            if not (dialect == "mysql" and MYSQL_ONLY.match(sql)):  # session settings, no data
                yield Statement(start, sql)
    if buf:
        yield Statement(start, adapt("".join(buf), dialect).strip())


def statements(body: str) -> tuple[str, Iterator[Statement]]:
    dialect = dialect_of(body)
    return dialect, _split(body, dialect)
