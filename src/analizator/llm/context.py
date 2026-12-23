# FILE: src/analizator/llm/context.py
"""Case context for an LLM prompt (SPEC §7.4-7.5).

Rows come only from the case database (opened read-only), never from evidence bytes. Every row is
rendered inside `<evidence id=".." nonce="..">` with a per-query random nonce; text from evidence
is sanitised so it cannot close or forge a block. The choice of rows is deterministic and recorded.
"""
import json
import secrets
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from analizator.llm import select
from analizator.llm.sanitize import sanitize
from analizator.llm.types import Task
from analizator.timeutil import to_iso

ITEM_LIMIT = 1200
NOTE_LIMIT = 600
OVERHEAD = 60  # characters of the <evidence ...></evidence> wrapper


@dataclass(frozen=True)
class CtxItem:
    ref: str  # "A<artifact id>" or "N<note id>"
    kind: str
    ts_ns: int | None
    text: str  # already sanitised


@dataclass(frozen=True)
class Context:
    task: Task
    header: str
    items: list[CtxItem]
    nonce: str
    omitted: int
    selection: dict[str, Any] = field(default_factory=dict)

    @property
    def refs(self) -> set[str]:
        return {i.ref for i in self.items}


def open_ro(db_path: str | Path) -> sqlite3.Connection:
    return sqlite3.connect(Path(db_path).resolve().as_uri() + "?mode=ro", uri=True)


def artifact_text(row: dict[str, Any], *, include_details: bool = True) -> str:
    parts = [f"time={to_iso(row['timestamp_ns']) if row['timestamp_ns'] is not None else '-'}",
             f"kind={row['kind']}", f"module={row['module']}"]
    if not include_details:
        return sanitize(" ".join(parts), ITEM_LIMIT)
    parts.append(f"path={row['source_path']}")
    if sev := row["data"].get("severity"):
        parts.append(f"severity={sev}")
    if row["attack"]:
        parts.append("attack=" + ",".join(map(str, row["attack"])))
    data = {k: v for k, v in row["data"].items() if k != "severity"}
    parts.append("data=" + json.dumps(data, sort_keys=True, ensure_ascii=False,
                                      separators=(",", ":"), default=str))
    return sanitize(" ".join(parts), ITEM_LIMIT)


def _header(con: sqlite3.Connection, *, include_details: bool) -> str:
    lines = []
    if include_details:
        for r in con.execute("SELECT id, path, format, size, sha256 FROM evidence ORDER BY id"):
            lines.append(f"evidence #{r[0]}: {Path(r[1]).name} format={r[2]} size={r[3]} sha256={r[4]}")
    total = con.execute("SELECT count(*) FROM artifacts").fetchone()[0]
    lines.append(f"artifacts in case: {total}")
    kinds = con.execute("SELECT kind, count(*) c FROM artifacts GROUP BY kind"
                        " ORDER BY c DESC, kind LIMIT 40").fetchall()
    lines.append("by kind: " + ", ".join(f"{k}={c}" for k, c in kinds))
    span = con.execute("SELECT min(timestamp_ns), max(timestamp_ns) FROM artifacts").fetchone()
    if span[0] is not None:
        lines.append(f"time span: {to_iso(span[0])} .. {to_iso(span[1])}")
    return "\n".join(sanitize(line, 400) for line in lines)


def _notes(con: sqlite3.Connection) -> Iterator[CtxItem]:
    for r in con.execute("SELECT id, target_type, target, author, body, created_ns FROM notes"
                         " ORDER BY id"):
        text = sanitize(f"analyst note on {r[1]}:{r[2]} by {r[3]}: {r[4]}", NOTE_LIMIT)
        yield CtxItem(f"N{r[0]}", "note", r[5], text)


def _streams(con: sqlite3.Connection, task: Task, question: str | None,
             artifact_id: int | None) -> list[Iterable[dict[str, Any]]]:
    if task == "explain":
        if artifact_id is None:
            raise ValueError("explain needs an artifact id")
        if con.execute("SELECT 1 FROM artifacts WHERE id = ?", (artifact_id,)).fetchone() is None:
            raise ValueError(f"no artifact {artifact_id} in the case")
        return [select.around(con, artifact_id), select.detections(con)]
    if task == "ask":
        if not question or not question.strip():
            raise ValueError("ask needs a question")
        return [select.matching(con, question), select.detections(con), select.annotated(con)]
    return [select.detections(con), select.annotated(con), select.timeline_sample(con)]


def build(db_path: str | Path, task: Task, question: str | None = None,
          artifact_id: int | None = None, budget: int = 48_000,
          nonce: str | None = None, *, include_notes: bool = True,
          include_details: bool = True) -> Context:
    con = open_ro(db_path)
    try:
        header = _header(con, include_details=include_details)
        used = len(header)
        items: list[CtxItem] = []
        seen: set[int] = set()
        omitted = candidates = 0
        notes = list(_notes(con)) if include_notes else []
        rows = (r for s in _streams(con, task, question, artifact_id) for r in s)
        for row in rows:
            if row["id"] in seen:
                continue
            seen.add(row["id"])
            candidates += 1
            text = artifact_text(row, include_details=include_details)
            if used + len(text) + OVERHEAD > budget * 0.85 and items:
                omitted += 1
                continue
            items.append(CtxItem(f"A{row['id']}", row["kind"], row["timestamp_ns"], text))
            used += len(text) + OVERHEAD
        for note in notes:
            if used + len(note.text) + OVERHEAD > budget:
                omitted += 1
                continue
            items.append(note)
            used += len(note.text) + OVERHEAD
    finally:
        con.close()
    selection = {"task": task, "budget": budget, "used": used, "candidates": candidates,
                 "include_notes": include_notes, "include_details": include_details,
                 "notes": len(notes), "included": len(items), "omitted": omitted,
                 "keywords": select.keywords(question or "") if task == "ask" else [],
                 "artifact_id": artifact_id}
    return Context(task, header, items, nonce or secrets.token_hex(8), omitted, selection)


def render(ctx: Context) -> str:
    out = [f'<evidence id="CASE" nonce="{ctx.nonce}">\n{ctx.header}\n</evidence>']
    for i in ctx.items:
        out.append(f'<evidence id="{i.ref}" nonce="{ctx.nonce}">{i.text}</evidence>')
    if ctx.omitted:
        out.append(f"({ctx.omitted} more matching records were left out to fit the context)")
    return "\n".join(out)
