"""Evaluate single-source Zircolite plans on a private, bounded SQLite projection."""
import datetime
import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from typing import Any

from analizator.detect.sigma_rule import Event, Unsupported

FULLTEXT = [{"table": "logs", "field": "_sigma_fulltext", "representation": "source-values-v1"}]
FUNCTIONS = frozenset("""
    abs avg char coalesce count dense_rank first_value group_concat ifnull instr json json_array
    json_array_length json_extract json_group_array json_group_object json_object json_quote
    json_type json_valid julianday lag last_value lead length like lower ltrim max min nullif
    rank regexp replace round row_number rtrim strftime substr sum total trim typeof unixepoch upper
""".split())


_SQL_WORD = re.compile(r"""'(?:''|[^'])*'|"(?:""|[^"])*"|`[^`]*`|\[[^\]]*\]|[A-Za-z_]\w*|[^\s]""")
_FIXED_REGEX = re.compile(r"""(?:\\[dDsSwWbB.\\^$*+?{}()\[\]|-]|\[(?:\\.|[^\]\\])+\]|[^\\(){}*+?|\[])+""")


def patterns(sql: str) -> dict[str, re.Pattern[str]]:
    """Only allow literal, fixed-width REGEXP tests in a plan.

    The SQLite progress handler cannot interrupt a Python regex callback.
    Exclude repetition, groups, alternation and backreferences here.
    """
    if not isinstance(sql, str) or len(sql) > 131072:
        raise Unsupported("invalid plan SQL")
    result: dict[str, re.Pattern[str]] = {}
    if "regexp" not in sql.lower():
        return result
    tokens = iter(_SQL_WORD.findall(sql))
    for token in tokens:
        if token.lower() != "regexp":
            continue
        literal = next(tokens, "")
        if len(literal) < 2 or not literal.startswith("'") or not literal.endswith("'"):
            raise Unsupported("REGEXP requires a literal pattern")
        pattern = literal[1:-1].replace("''", "'")
        if len(pattern) > 256 or not _FIXED_REGEX.fullmatch(pattern):
            raise Unsupported("unsupported or oversized plan REGEXP")
        try:
            result[pattern] = re.compile(pattern)
        except re.error as exc:
            raise Unsupported("invalid plan REGEXP") from exc
    return result


def keyword(doc: Event) -> bool:
    version = doc.get("schema_version", 1)
    if version not in (1, 2, 3):
        raise Unsupported("unsupported Zircolite schema")
    if version == 3:
        if doc.get("fulltext") != FULLTEXT:
            raise Unsupported("expected source-values-v1 fulltext")
        return True
    if doc.get("fulltext"):
        raise Unsupported("fulltext requires schema 3")
    return False


def ident(name: str) -> str:
    if not isinstance(name, str) or not re.fullmatch(r"[A-Za-z_][A-Za-z_0-9]{0,127}", name):
        raise Unsupported("invalid plan identifier")
    return '"' + name + '"'


def timestamp(ns: int | None) -> str | None:
    if ns is None:
        return None
    secs, frac = divmod(ns, 1_000_000_000)
    return datetime.datetime.fromtimestamp(secs, datetime.UTC).strftime("%Y-%m-%dT%H:%M:%S") + f".{frac:09d}Z"


@dataclass
class Pipeline:
    columns: list[str]
    stages: list[Event]
    query: str
    fulltext: bool

    @classmethod
    def parse(cls, doc: Event) -> Pipeline:
        plan = doc["correlation_plan"]
        needs_text = keyword(doc)
        if (not isinstance(plan, dict) or plan.get("version") not in (2, 3)
                or plan["version"] != doc.get("schema_version")):
            raise Unsupported("invalid correlation plan version")
        if plan.get("event_id_field") != "row_id" or plan.get("source_tables") != {"0": "logs"}:
            raise Unsupported("expected single logs source with row_id")
        if plan.get("fulltext", []) != (FULLTEXT if needs_text else []):
            raise Unsupported("plan fulltext requirements mismatch")
        if tuple(map(int, str(plan["sqlite_min_version"]).split("."))) > sqlite3.sqlite_version_info:
            raise Unsupported("SQLite version too old")
        if not isinstance(plan.get("required_fields"), dict) or set(plan["required_fields"]) != {"logs"}:
            raise Unsupported("expected fields of logs only")
        columns = plan["required_fields"]["logs"]
        if not isinstance(columns, list) or "row_id" not in columns or len(columns) > 256:
            raise Unsupported("invalid plan fields")
        for col in columns:
            ident(col)
            if col.lower() == "_sigma_fulltext" and not needs_text:
                raise Unsupported("missing fulltext requirement")
        if needs_text and "_sigma_fulltext" not in columns:
            raise Unsupported("plan missing keyword column")
        stages = plan["prepare"]
        if not isinstance(stages, list) or not 1 <= len(stages) <= 64:
            raise Unsupported("invalid stage count")
        for stage in stages:
            if not isinstance(stage, dict) or not isinstance(stage.get("name"), str):
                raise Unsupported("invalid stage")
            ident(stage["name"])
            if not stage["name"].startswith("sigma_"):
                raise Unsupported("reserved stage name")
        result = cls(columns, stages, plan["query"], needs_text)
        with closing(Projection(columns)) as db:
            try:
                list(db.run(result))
            except sqlite3.Error as exc:
                raise Unsupported(f"plan validation: {exc}") from exc
        return result


class Projection:
    """Never receives the case connection or exposes source paths to plan SQL."""

    def __init__(self, columns: list[str]):
        self.cols = sorted({c.lower() for c in columns} | {"row_id"})
        if len(self.cols) > 512:
            raise Unsupported("more than 512 projected columns")
        self.db = sqlite3.connect(":memory:", cached_statements=64)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA temp_store=MEMORY")
        self.db.execute("PRAGMA trusted_schema=OFF")
        self.db.execute("PRAGMA max_page_count=65536")
        self.db.setlimit(sqlite3.SQLITE_LIMIT_ATTACHED, 0)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_LENGTH, 4 << 20)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_SQL_LENGTH, 128 << 10)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_EXPR_DEPTH, 100)
        self.db.setlimit(sqlite3.SQLITE_LIMIT_COMPOUND_SELECT, 64)
        self.db.execute("SELECT value FROM json_each('[]')").fetchall()
        schema = ", ".join(ident(c) + (" INTEGER PRIMARY KEY" if c == "row_id" else
                                      " INTEGER" if c == "eventid" else " TEXT COLLATE NOCASE") for c in self.cols)
        self.db.execute(f"CREATE TABLE logs ({schema})")
        self.insert = "INSERT INTO logs VALUES (" + ",".join("?" for _ in self.cols) + ")"
        self.db.execute("CREATE TABLE origins (id INTEGER PRIMARY KEY, source TEXT, ts INTEGER, data TEXT)")
        self.tables = {"logs", "json_each"}
        self.steps = 0
        self.regexes: dict[str, re.Pattern[str]] = {}
        self.db.create_function("regexp", 2, self._regexp, deterministic=True)
        self.allowed_columns: set[str] = set()

    def _regexp(self, pattern: str, value: Any) -> int | None:
        if value is None:
            return None
        if pattern not in self.regexes or len(str(value)) > 65536:
            raise ValueError("unapproved regex or oversized input")
        return int(self.regexes[pattern].search(str(value)) is not None)

    def close(self) -> None:
        self.db.close()

    def add(self, row: Event, fields: Event) -> None:
        def value(key: str) -> Any:
            if key == "row_id":
                return row["id"]
            if key == "systemtime":
                return timestamp(row["timestamp_ns"])
            v = fields.get(key)
            return json.dumps(v, ensure_ascii=False) if isinstance(v, list) else v

        self.db.execute(self.insert, [value(k) for k in self.cols])
        d = row["data"]
        data = {k: d.get(k) for k in ("event_id", "computer", "record_id", "recovered")}
        self.db.execute("INSERT INTO origins VALUES (?,?,?,?)",
                        (row["id"], row["source_path"], row["timestamp_ns"], json.dumps(data)))

    def _authorize(self, action: int, name: str | None, arg: str | None, db: str | None, source: str | None) -> int:
        if action == sqlite3.SQLITE_READ and name == "logs" and arg and arg.lower() not in self.allowed_columns:
            return sqlite3.SQLITE_DENY
        allowed = (action == sqlite3.SQLITE_SELECT or
                   (action == sqlite3.SQLITE_RECURSIVE and source == "path") or
                   (action == sqlite3.SQLITE_READ and name in self.tables) or
                   (action == sqlite3.SQLITE_FUNCTION and arg in FUNCTIONS and (arg != "regexp" or bool(self.regexes))))
        return sqlite3.SQLITE_OK if allowed else sqlite3.SQLITE_DENY

    def _progress(self) -> int:
        self.steps += 1
        return int(self.steps > 50000)

    def _select(self, sql: str) -> sqlite3.Cursor:
        if not isinstance(sql, str) or not re.match(r"\s*(SELECT|WITH)\b", sql, re.I):
            raise Unsupported("expected SELECT stage")
        self.regexes = patterns(sql)
        self.db.set_authorizer(self._authorize)
        return self.db.execute(sql)

    def run(self, plan: Pipeline) -> Iterator[tuple[Event, Event]]:
        self.steps = 0
        self.allowed_columns = {c.lower() for c in plan.columns}
        self.db.execute("SAVEPOINT stages")
        self.db.set_progress_handler(self._progress, 10000)
        try:
            for i, stage in enumerate(plan.stages):
                name = ident(stage["name"])
                cur = self._select(stage["select"])
                cols = [ident(c[0]) for c in cur.description]
                self.db.set_authorizer(None)
                self.db.execute(f"CREATE TABLE {name} ({','.join(cols)})")
                insert = f"INSERT INTO {name} VALUES (" + ",".join("?" for _ in cols) + ")"
                while True:
                    self.db.set_authorizer(self._authorize)
                    batch = cur.fetchmany(256)
                    self.db.set_authorizer(None)
                    if not batch:
                        break
                    self.db.executemany(insert, batch)
                self.tables.add(stage["name"])
                indexes = stage.get("indexes", [])
                if not isinstance(indexes, list) or len(indexes) > 32:
                    raise Unsupported("invalid stage indexes")
                for j, index in enumerate(indexes):
                    if not isinstance(index, list) or not index or len(index) > 64:
                        raise Unsupported("invalid index")
                    keys = ",".join(ident(k) for k in index)
                    self.db.execute(f"CREATE INDEX idx_{i}_{j} ON {name} ({keys})")
            result = self._select(plan.query)
            required = {"event_ids", "metric_name", "metric_value", "group_keys", "window_start", "window_end"}
            if not required.issubset({c[0] for c in result.description}):
                raise Unsupported("incomplete alert projection")
            for alert in result:
                raw = json.loads(alert["event_ids"])
                if not isinstance(raw, list) or not raw or len(raw) > 10000 or not all(
                        isinstance(k, str) and re.fullmatch("0:[0-9]+", k) for k in raw):
                    raise Unsupported("invalid or oversized evidence list")
                evidence = {int(k[2:]) for k in raw}
                self.db.set_authorizer(None)
                records = self.db.execute("SELECT id,source,ts,data FROM origins WHERE id IN "
                                          "(SELECT value FROM json_each(?)) ORDER BY ts,id",
                                          (json.dumps(list(evidence)),)).fetchall()
                self.db.set_authorizer(self._authorize)
                if len(records) != len(evidence):
                    raise Unsupported("unknown evidence id")
                last = records[-1]
                ids = [r["id"] for r in records]
                if not all(isinstance(alert[k], (str, int, float, type(None))) for k in required):
                    raise Unsupported("non-scalar plan result")
                yield {"id": last["id"], "source_path": last["source"], "timestamp_ns": last["ts"],
                       "data": json.loads(last["data"])}, {
                    "correlation": alert["metric_name"], "count": alert["metric_value"],
                    "group": json.loads(alert["group_keys"]), "artifact_ids": ids,
                    "window_start": alert["window_start"], "window_end": alert["window_end"],
                }
        finally:
            self.db.set_authorizer(None)
            self.db.set_progress_handler(None, 0)
            self.tables = {"logs", "json_each"}
            if self.db.in_transaction:
                self.db.execute("ROLLBACK TO stages")
                self.db.execute("RELEASE stages")
