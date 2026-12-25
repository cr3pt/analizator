"""Evaluate Zircolite plans on a private, bounded SQLite projection."""
import datetime
import json
import re
import sqlite3
from collections.abc import Iterator
from contextlib import closing
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator.detect.sigma_rule import Event, Unsupported
from analizator.detect.zircolite_rules import CIDR_FUNCTION, cidr_contains
from analizator.detect.zircolite_strict import STRICT, register, sqlite_text

FULLTEXT = [{"table": "logs", "field": "_sigma_fulltext", "representation": "source-values-v1"}]
# Zircolite v4.11 plans report when the input ends before an absence deadline.
# It is not a detection and must not cause completed windows to be discarded.
DIAGNOSTIC_REASONS = frozenset({"invalid_timestamp", "missing_group_key", "incomplete_window"})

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


def _requirements(doc: Event, version: int) -> None:
    if "presence" in doc:
        raise Unsupported("source field presence was not captured")
    if version == 5:
        names = doc.get("required_sql_functions")
        if (not isinstance(names, list) or not names
                or any(not isinstance(n, str) or n not in STRICT | {CIDR_FUNCTION} for n in names)
                or len(set(names)) != len(names) or names == [CIDR_FUNCTION]):
            raise Unsupported("invalid schema 5 functions")
        return
    expected = [CIDR_FUNCTION] if version == 4 else []
    if doc.get("required_sql_functions", []) != expected:
        raise Unsupported("unsupported Zircolite function requirements")


def keyword(doc: Event) -> bool:
    version = doc.get("schema_version", 1)
    if type(version) is not int or version not in (1, 2, 3, 4, 5):
        raise Unsupported("unsupported Zircolite schema")
    _requirements(doc, version)
    if version == 3 or (version >= 4 and "fulltext" in doc):
        if doc.get("fulltext") != FULLTEXT:
            raise Unsupported("expected source-values-v1 fulltext")
        return True
    if doc.get("fulltext"):
        raise Unsupported("fulltext requires schema 3 or newer")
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


CHANNELS = {
    "security": "security", "system": "system", "application": "application",
    "sysmon": "microsoft-windows-sysmon/operational",
    "powershell": "microsoft-windows-powershell/operational",
    "defender": "microsoft-windows-windows defender/operational",
}


def read_sources(path: Path) -> dict[str, str]:
    channels = dict(CHANNELS)
    if not path.is_file() or path.is_symlink() or path.parent.is_symlink():
        return channels
    if path.stat().st_size > 65536:
        raise Unsupported("source mapping exceeds 64 KiB")
    entries = json.loads(path.read_text(encoding="utf-8-sig"))
    if not isinstance(entries, dict) or len(entries) > 64:
        raise Unsupported("expected up to 64 table to channel mappings")
    for table, channel in entries.items():
        ident(table)
        key = table.lower()
        if key in {"logs", "origins", "json_each"} or key.startswith(("sigma_", "sqlite_", "idx_")):
            raise Unsupported(f"reserved source table: {table}")
        if not isinstance(channel, str) or not channel.strip() or len(channel) > 256:
            raise Unsupported(f"invalid channel for {table}")
        if key in channels and channels[key] != channel.strip().casefold():
            raise Unsupported(f"conflicting source mapping: {table}")
        channels[key] = channel.strip().casefold()
    return channels


@dataclass
class Pipeline:
    sources: dict[str, str]
    fields: dict[str, set[str]]
    routes: dict[str, str]
    text_tables: set[str]
    stages: list[Event]
    query: str
    diagnostics: str | None
    fulltext: bool
    functions: frozenset[str]
    strict: bool

    @classmethod
    def parse(cls, doc: Event, channels: dict[str, str] | None = None) -> Pipeline:
        plan = doc["correlation_plan"]
        if (not isinstance(plan, dict) or type(plan.get("version")) is not int
                or plan["version"] not in (2, 3, 4, 5) or type(doc.get("schema_version")) is not int
                or plan["version"] != doc.get("schema_version")):
            raise Unsupported("invalid correlation plan version")
        _requirements(doc, plan["version"])
        _requirements(plan, plan["version"])
        functions = frozenset(plan.get("required_sql_functions", []))
        if functions != frozenset(doc.get("required_sql_functions", [])):
            raise Unsupported("plan function requirements mismatch")
        if tuple(map(int, str(plan["sqlite_min_version"]).split("."))) > sqlite3.sqlite_version_info:
            raise Unsupported("SQLite version too old")
        mapping = plan.get("source_tables")
        required = plan.get("required_fields")
        if (plan.get("event_id_field") != "row_id" or not isinstance(mapping, dict)
                or not 1 <= len(mapping) <= 16 or not isinstance(required, dict)):
            raise Unsupported("expected 1..16 sources with row_id")
        sources: dict[str, str] = {}
        fields: dict[str, set[str]] = {}
        routes: dict[str, str] = {}
        known = CHANNELS if channels is None else channels
        for slot, name in mapping.items():
            ident(name)
            table = name.lower()
            if not isinstance(slot, str) or not re.fullmatch(r"0|[1-9][0-9]{0,5}", slot) or table in fields:
                raise Unsupported("invalid source identifier or duplicate table")
            if table != "logs":
                if table not in known:
                    raise Unsupported(f"unmapped EVTX table: {name}")
                routes[table] = known[table]
            cols = required.get(name)
            if not isinstance(cols, list) or "row_id" not in cols or len(cols) > 256:
                raise Unsupported("invalid plan fields")
            for col in cols:
                ident(col)
            sources[slot] = table
            fields[table] = {col.lower() for col in cols}
        if sum(map(len, fields.values())) > 256:
            raise Unsupported("more than 256 columns in plan")
        if set(mapping.values()) != set(required):
            raise Unsupported("required_fields does not match source_tables")
        if len(set(routes.values())) != len(routes) or (routes and "logs" in fields):
            raise Unsupported("overlapping EVTX sources")
        text_tables = {table for table, cols in fields.items() if "_sigma_fulltext" in cols}
        if ((plan["version"] < 4 and bool(text_tables) != (plan["version"] == 3))
                or plan.get("fulltext", []) != doc.get("fulltext", [])):
            raise Unsupported("plan fulltext requirements mismatch")
        expected = [dict(FULLTEXT[0], table=t) for t in mapping.values() if t.lower() in text_tables]
        declared = plan.get("fulltext", [])
        if not isinstance(declared, list) or len(declared) != len(expected) or any(t not in declared for t in expected):
            raise Unsupported("invalid source-values-v1 requirement")
        stages = plan["prepare"]
        if not isinstance(stages, list) or not 1 <= len(stages) <= 64:
            raise Unsupported("invalid stage count")
        for stage in stages:
            if not isinstance(stage, dict) or not isinstance(stage.get("name"), str):
                raise Unsupported("invalid stage")
            ident(stage["name"])
            if not stage["name"].startswith("sigma_"):
                raise Unsupported("reserved stage name")
        result = cls(sources, fields, routes, text_tables, stages, plan["query"],
                     plan.get("diagnostics"), bool(text_tables), functions, plan["version"] == 5)
        with closing(Projection([result])) as db:
            try:
                list(db.run(result))
            except sqlite3.Error as exc:
                raise Unsupported(f"plan validation: {exc}") from exc
        return result


class Projection:
    """Never receives the case connection or exposes source paths to plan SQL."""

    def __init__(self, plans: list[Pipeline]):
        schema_fields: dict[str, set[str]] = {}
        self.routes: dict[str, str] = {}
        for plan in plans:
            self.routes.update(plan.routes)
            for table, cols in plan.fields.items():
                schema_fields.setdefault(table, set()).update(cols)
        self.cols = {c for cols in schema_fields.values() for c in cols}
        if sum(map(len, schema_fields.values())) > 512:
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
        self.inserts: dict[str, tuple[str, list[str]]] = {}
        for table, names in schema_fields.items():
            columns = sorted(names)
            schema = ", ".join(ident(c) + (" INTEGER PRIMARY KEY" if c == "row_id" else
                                          " INTEGER" if c == "eventid" else " TEXT COLLATE NOCASE") for c in columns)
            self.db.execute(f"CREATE TABLE {ident(table)} ({schema})")
            insert = f"INSERT INTO {ident(table)} VALUES (" + ",".join("?" for _ in columns) + ")"
            self.inserts[table] = insert, columns
        self.db.execute("CREATE TABLE origins (id INTEGER PRIMARY KEY, source TEXT, ts INTEGER, data TEXT, channel TEXT)")
        self.tables = {"json_each"}
        self.steps = 0
        self.regexes: dict[str, re.Pattern[str]] = {}
        self.functions: frozenset[str] = frozenset()
        self.strict = False
        if any(plan.strict for plan in plans):
            register(self.db)
        self.db.create_function(CIDR_FUNCTION, 2, cidr_contains, deterministic=True)
        self.db.create_function("regexp", 2, self._regexp, deterministic=True)
        self.allowed_columns: dict[str, set[str]] = {}

    def _regexp(self, pattern: str, value: Any) -> int | None:
        if value is None:
            return 0 if self.strict else None
        if pattern not in self.regexes or (isinstance(value, bytes) and len(value) > 65536):
            raise ValueError("unapproved regex or oversized input")
        text = sqlite_text(value) if self.strict else str(value)
        if len(text) > 65536:
            raise ValueError("unapproved regex or oversized input")
        return int(self.regexes[pattern].search(text) is not None)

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

        d = row["data"]
        channel = str(d.get("channel") or "").casefold()
        included = False
        for table, (insert, columns) in self.inserts.items():
            if table == "logs" or self.routes[table] == channel:
                self.db.execute(insert, [value(k) for k in columns])
                included = True
        if not included:
            return
        data = {k: d.get(k) for k in ("event_id", "computer", "record_id", "recovered")}
        self.db.execute("INSERT INTO origins VALUES (?,?,?,?,?)",
                        (row["id"], row["source_path"], row["timestamp_ns"], json.dumps(data), channel))

    def _authorize(self, action: int, name: str | None, arg: str | None, db: str | None, source: str | None) -> int:
        if (action == sqlite3.SQLITE_READ and name in self.inserts and arg
                and arg.lower() not in self.allowed_columns.get(name, set())):
            return sqlite3.SQLITE_DENY
        if action == sqlite3.SQLITE_FUNCTION:
            if arg == "regexp":
                permitted = self.regexes and (not self.strict or arg in self.functions)
                return sqlite3.SQLITE_OK if permitted else sqlite3.SQLITE_DENY
            if arg == CIDR_FUNCTION or arg in STRICT:
                return sqlite3.SQLITE_OK if arg in self.functions else sqlite3.SQLITE_DENY
        allowed = (action == sqlite3.SQLITE_SELECT or
                   (action == sqlite3.SQLITE_RECURSIVE and source == "path") or
                   (action == sqlite3.SQLITE_READ and name in self.tables) or
                   (action == sqlite3.SQLITE_FUNCTION and arg in FUNCTIONS))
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

    def _diagnose(self, sql: str) -> dict[str, int]:
        result = self._select(sql)
        if sorted(c[0] for c in result.description) != ["count", "reason"]:
            raise Unsupported("expected diagnostic reason and count")
        totals: dict[str, int] = {}
        for index, row in enumerate(result):
            reason, count = row["reason"], row["count"]
            if index >= 128 or not isinstance(reason, str) or reason not in DIAGNOSTIC_REASONS:
                raise Unsupported("unknown or oversized diagnostic result")
            if not isinstance(count, int) or count < 0:
                raise Unsupported("invalid diagnostic count")
            if count:
                totals[reason] = totals.get(reason, 0) + count
        return totals

    def run(self, plan: Pipeline, diagnostics: dict[str, int] | None = None) -> Iterator[tuple[Event, Event]]:
        self.steps = 0
        self.functions = plan.functions
        self.strict = plan.strict
        self.allowed_columns = plan.fields
        self.tables = {"json_each", *plan.fields}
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
            if plan.diagnostics is not None:
                totals = self._diagnose(plan.diagnostics)
                if diagnostics is not None:
                    diagnostics.update(totals)
            result = self._select(plan.query)
            required = {"event_ids", "metric_name", "metric_value", "group_keys", "window_start", "window_end"}
            if not required.issubset({c[0] for c in result.description}):
                raise Unsupported("incomplete alert projection")
            for alert in result:
                raw = json.loads(alert["event_ids"])
                if not isinstance(raw, list) or not raw or len(raw) > 10000 or not all(
                        isinstance(k, str) and re.fullmatch("[0-9]{1,6}:[0-9]{1,19}", k) for k in raw):
                    raise Unsupported("invalid or oversized evidence list")
                evidence: dict[int, str] = {}
                for key in raw:
                    slot, number = key.split(":")
                    table = plan.sources.get(slot)
                    rid = int(number)
                    if table is None or evidence.get(rid, table) != table:
                        raise Unsupported("invalid evidence source")
                    evidence[rid] = table
                self.db.set_authorizer(None)
                records = self.db.execute("SELECT id,source,ts,data,channel FROM origins WHERE id IN "
                                          "(SELECT value FROM json_each(?)) ORDER BY ts,id",
                                          (json.dumps(list(evidence)),)).fetchall()
                self.db.set_authorizer(self._authorize)
                if len(records) != len(evidence):
                    raise Unsupported("unknown evidence id")
                for record in records:
                    table = evidence[record["id"]]
                    if table != "logs" and plan.routes[table] != record["channel"]:
                        raise Unsupported("evidence does not belong to declared source")
                last = records[-1]
                ids = [r["id"] for r in records]
                if not all(isinstance(alert[k], (str, int, float, type(None))) for k in required):
                    raise Unsupported("non-scalar plan result")
                yield {"id": last["id"], "source_path": last["source"], "timestamp_ns": last["ts"],
                       "data": json.loads(last["data"])}, {
                    **({"artifact_sources": [evidence[k] for k in ids]} if plan.routes else {}),
                    "correlation": alert["metric_name"], "count": alert["metric_value"],
                    "group": json.loads(alert["group_keys"]), "artifact_ids": ids,
                    "window_start": alert["window_start"], "window_end": alert["window_end"],
                }
        finally:
            self.db.set_authorizer(None)
            self.db.set_progress_handler(None, 0)
            self.tables = {"json_each"}
            if self.db.in_transaction:
                self.db.execute("ROLLBACK TO stages")
                self.db.execute("RELEASE stages")
