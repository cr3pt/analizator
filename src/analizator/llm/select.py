# FILE: src/analizator/llm/select.py
"""Deterministic choice of case rows for an LLM prompt (SPEC §7.5), read-only SQL.

Each function yields artifact rows in priority order; context.build() de-duplicates them and
stops at the character budget. Nothing here reads evidence bytes, only the case database.
"""
import json
import re
import sqlite3
from collections.abc import Iterator
from typing import Any

CANDIDATES = 2000
KEYWORDS = 12
SEVERITY_RANK = "CASE json_extract(data, '$.severity') WHEN 'high' THEN 0 WHEN 'medium' THEN 1 ELSE 2 END"
COLS = "id, module, kind, source_path, timestamp_ns, data, attack"


def _rows(con: sqlite3.Connection, sql: str, args: tuple[Any, ...] = ()) -> Iterator[dict[str, Any]]:
    for r in con.execute(sql, args):
        yield {"id": r[0], "module": r[1], "kind": r[2], "source_path": r[3],
               "timestamp_ns": r[4], "data": json.loads(r[5]), "attack": json.loads(r[6])}


def detections(con: sqlite3.Connection) -> Iterator[dict[str, Any]]:
    """High, then medium severity; then anything mapped to ATT&CK."""
    yield from _rows(con, f"SELECT {COLS} FROM artifacts WHERE json_extract(data, '$.severity')"
                     f" IN ('high', 'medium') ORDER BY {SEVERITY_RANK}, timestamp_ns, id"
                     f" LIMIT {CANDIDATES}")
    yield from _rows(con, f"SELECT {COLS} FROM artifacts WHERE attack != '[]'"
                     f" ORDER BY timestamp_ns, id LIMIT {CANDIDATES}")


def annotated(con: sqlite3.Connection) -> Iterator[dict[str, Any]]:
    """Artifacts the analyst tagged or wrote a note on."""
    yield from _rows(con, f"SELECT {COLS} FROM artifacts WHERE CAST(id AS TEXT) IN ("
                     "SELECT target FROM tag_links WHERE target_type = 'artifact' UNION "
                     "SELECT target FROM notes WHERE target_type = 'artifact')"
                     f" ORDER BY timestamp_ns, id LIMIT {CANDIDATES}")


def timeline_sample(con: sqlite3.Connection, n: int = 200) -> Iterator[dict[str, Any]]:
    """About n rows spread evenly over the time-ordered artifacts."""
    total = con.execute("SELECT count(*) FROM artifacts WHERE timestamp_ns IS NOT NULL").fetchone()[0]
    step = max(1, total // n)
    yield from _rows(con, f"SELECT {COLS} FROM (SELECT *, row_number() OVER"
                     " (ORDER BY timestamp_ns, id) - 1 AS rn FROM artifacts"
                     " WHERE timestamp_ns IS NOT NULL) WHERE rn % ? = 0 ORDER BY rn LIMIT ?",
                     (step, n))


def keywords(question: str) -> list[str]:
    words = re.findall(r"[\w.\-/:@]{3,}", question.lower())
    stop = {"the", "and", "what", "which", "when", "where", "who", "jaki", "jakie", "czy",
            "kiedy", "gdzie", "ktory", "ktore", "oraz", "how", "with", "from", "this", "that"}
    return list(dict.fromkeys(w for w in words if w not in stop))[:KEYWORDS]


def matching(con: sqlite3.Connection, question: str) -> Iterator[dict[str, Any]]:
    """Rows containing the most question keywords (path, kind, module or data), case-insensitive."""
    words = keywords(question)
    if not words:
        return
    hay = "lower(source_path || ' ' || kind || ' ' || module || ' ' || data)"
    score = " + ".join(f"(instr({hay}, ?) > 0)" for _ in words)
    yield from _rows(con, f"SELECT {COLS} FROM (SELECT *, ({score}) AS score FROM artifacts)"
                     f" WHERE score > 0 ORDER BY score DESC, {SEVERITY_RANK}, timestamp_ns, id"
                     f" LIMIT {CANDIDATES}", tuple(words))


def around(con: sqlite3.Connection, artifact_id: int, n: int = 20) -> Iterator[dict[str, Any]]:
    """The artifact, rows from the same source file, then its neighbours in time."""
    yield from _rows(con, f"SELECT {COLS} FROM artifacts WHERE id = ?", (artifact_id,))
    yield from _rows(con, f"SELECT {COLS} FROM artifacts WHERE source_path ="
                     " (SELECT source_path FROM artifacts WHERE id = ?) AND id != ?"
                     " ORDER BY timestamp_ns, id LIMIT ?", (artifact_id, artifact_id, n))
    ts = con.execute("SELECT timestamp_ns FROM artifacts WHERE id = ?", (artifact_id,)).fetchone()
    if ts and ts[0] is not None:
        yield from _rows(con, f"SELECT {COLS} FROM artifacts WHERE timestamp_ns IS NOT NULL"
                         " ORDER BY abs(timestamp_ns - ?), id LIMIT ?", (ts[0], 2 * n))
