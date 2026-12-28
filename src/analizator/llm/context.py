# FILE: src/analizator/llm/context.py
"""Case context for an LLM prompt (SPEC §7.4-7.5).

Rows come only from the case database (opened read-only), never from evidence bytes. Every row is
rendered inside `<evidence id=".." nonce="..">` with a per-query random nonce; text from evidence
is sanitised so it cannot close or forge a block. The choice of rows is deterministic and recorded.
"""
import json
import secrets
import sqlite3
from collections.abc import Iterable, Iterator, Sequence
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any

from analizator.llm import select, targeted
from analizator.llm.sanitize import sanitize
from analizator.llm.types import Task
from analizator.timeutil import to_iso

ITEM_LIMIT = 1200
NOTE_LIMIT = 600
OVERHEAD = 60  # characters of the <evidence ...></evidence> wrapper


@dataclass(frozen=True)
class CtxItem:
    ref: str  # "A<artifact id>", "F<selection index>" or "N<note id>"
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


def _build_targeted(con: sqlite3.Connection, case_dir: Path, task: Task, budget: int, nonce: str,
                    ids: Sequence[int], paths: Sequence[dict[str, Any]], *,
                    include_details: bool) -> Context:
    if not 1000 <= budget <= 2_000_000:
        raise ValueError("LLM context budget must be between 1000 and 2000000 characters")
    items: list[CtxItem] = []
    header = ("Selected saved records only." if task == "explain_selected"
              else "Selected files and only saved findings from their exact evidence scope.")
    selection: dict[str, Any] = {"task": task, "budget": budget, "include_notes": False,
                                 "include_details": include_details}
    # Reserve room for reporting bounded input and unknown provenance outside the records.
    used = len(header) + OVERHEAD + 250
    omitted = candidates = uncertain = truncated = vm_omitted = 0
    scoped_vm: list[tuple[int, dict[str, Any]]] = []

    def add(ref: str, kind: str, ts: int | None, text: str) -> None:
        nonlocal used, omitted, candidates, truncated
        candidates += 1
        limit = len(text) + OVERHEAD
        if candidates > targeted.MAX_TARGETED_ROWS or used + limit > budget:
            omitted += 1
        else:
            items.append(CtxItem(ref, kind, ts, text))
            used += limit
            truncated += text.endswith(" [...cut]")

    if task == "explain_selected":
        if paths:
            raise ValueError("Alert explanation accepts only artifact IDs")
        selected = targeted.artifact_ids(ids)
        selection["artifact_ids"] = selected
        rows: Iterable[dict[str, Any]] = targeted.selected_rows(con, selected)
    else:
        if ids:
            raise ValueError("File explanation accepts only selected file scopes")
        selected_files = targeted.file_scopes(paths)
        selection["files"] = len(selected_files)
        for i, file in enumerate(selected_files, 1):
            known = targeted.known_hash(con, file)  # validates the registration as well
            payload = ({"path": file["path"],
                        "scope": {k: file[k] for k in ("partition", "volume", "snapshot", "shadow", "evidence_id")},
                        "metadata": {**file["metadata"], **known}} if include_details else {})
            add(f"F{i}", "file", None, sanitize(targeted.metadata_text(payload), ITEM_LIMIT))
            if include_details:
                records, unscoped, unavailable = targeted.vm_findings(case_dir, file)
                vm_omitted += unavailable
                uncertain += unscoped
                scoped_vm.extend((i, record) for record in records)
        rows, unscoped = targeted.file_rows(con, selected_files)
        uncertain += unscoped
    for row in rows:
        if candidates >= targeted.MAX_TARGETED_ROWS:
            omitted += 1
            candidates += 1
            continue
        add(f"A{row['id']}", row["kind"], row["timestamp_ns"], artifact_text(row, include_details=include_details))
    for i, (file_id, data) in enumerate(scoped_vm, 1):
        add(f"V{i}", "vm_report", None, sanitize(targeted.metadata_text({"file_ref": f"F{file_id}", **data}), ITEM_LIMIT))
    if not items:
        raise ValueError("The selection does not fit the LLM context budget")
    selection.update(used=used, candidates=candidates, included=len(items), omitted=omitted,
                     unknown_scope=uncertain, shortened=truncated, vm_omitted=vm_omitted)
    return Context(task, header, items, nonce, omitted, selection)


def build(db_path: str | Path, task: Task, question: str | None = None,
          artifact_id: int | None = None, budget: int = 48_000,
          nonce: str | None = None, *, include_notes: bool = True,
          include_details: bool = True, artifact_ids: Sequence[int] = (),
          files: Sequence[dict[str, Any]] = ()) -> Context:
    con = open_ro(db_path)
    try:
        if task in ("explain_selected", "explain_files"):
            if question is not None or artifact_id is not None:
                raise ValueError("Use only a targeted selection")
            con.execute("BEGIN")  # every selected record is from one consistent database snapshot
            return _build_targeted(con, Path(db_path).parent, task, budget, nonce or secrets.token_hex(8), artifact_ids, files,
                                   include_details=include_details)
        if artifact_ids or files:
            raise ValueError("The selected records are only supported by targeted explanations")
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
    if unknown := ctx.selection.get("unknown_scope"):
        out.append(f"({unknown} same-path records without verified source scope were excluded)")
    if shortened := ctx.selection.get("shortened"):
        out.append(f"({shortened} records have details truncated at the per-record limit)")
    if vm_omitted := ctx.selection.get("vm_omitted"):
        out.append(f"({vm_omitted} VM report(s) omitted or unavailable due to limits or history validation)")
    return "\n".join(out)
