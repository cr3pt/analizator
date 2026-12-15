# FILE: src/analizator/preview/blocks.py
"""Preview block schema v1 (INTERFACES "Podglad"): builders used by plugins in the worker.

A block is a plain JSON object. The worker builds it, the parent re-validates every field
(preview/validate.py), so these helpers only keep honest plugins inside the limits.
"""
from typing import Any

SEVERITIES = ("info", "low", "medium", "high")
MAX_TEXT = 2_000_000  # characters in one text block
MAX_CELL = 4096
MAX_ROWS = 5000
MAX_COLS = 64
MAX_ITEMS = 5000
MAX_PIXELS = 16_000_000  # width * height of one RGBA image
MAX_SIDE = 8192
MAX_BLOCKS = 64
MAX_OUTPUT = 96 << 20  # raw bytes of all blocks of one preview (JSON + pixels)

Block = dict[str, Any]


def cell(v: Any) -> str | int | float | bool | None:
    if v is None or type(v) in (int, bool):
        return v
    if type(v) is float:
        return v if v == v and abs(v) != float("inf") else str(v)
    if isinstance(v, bytes):
        return f"<{len(v)} bytes> {v[:64].hex()}"
    return str(v)[:MAX_CELL]


def text(title: str, body: str, encoding: str = "", truncated: bool = False) -> Block:
    return {"type": "text", "title": title, "text": body[:MAX_TEXT], "encoding": encoding,
            "truncated": truncated or len(body) > MAX_TEXT}


def properties(title: str, items: list[tuple[str, Any]]) -> Block:
    return {"type": "properties", "title": title,
            "items": [[str(k)[:MAX_CELL], cell(v)] for k, v in items[:MAX_ITEMS]]}


def table(title: str, columns: list[str], rows: list[list[Any]], truncated: bool = False) -> Block:
    cols = [str(c)[:MAX_CELL] for c in columns[:MAX_COLS]]
    out = [[cell(v) for v in r[:MAX_COLS]] for r in rows[:MAX_ROWS]]
    return {"type": "table", "title": title, "columns": cols, "rows": out,
            "truncated": truncated or len(rows) > MAX_ROWS}


def finding(severity: str, kind: str, detail: str, location: str = "") -> dict[str, str]:
    assert severity in SEVERITIES
    return {"severity": severity, "kind": kind[:128], "detail": detail[:MAX_CELL], "location": location[:512]}


def findings(title: str, items: list[dict[str, str]]) -> Block:
    return {"type": "findings", "title": title, "items": items[:MAX_ITEMS]}


def image(title: str, width: int, height: int, rgba: bytes) -> Block:
    """rgba: width*height*4 bytes, row-major, no padding; sent as base64 inside the JSON."""
    import base64

    assert len(rgba) == width * height * 4 and width * height <= MAX_PIXELS
    return {"type": "image", "title": title, "width": width, "height": height,
            "rgba": base64.b64encode(rgba).decode("ascii")}


def nav(page: int, pages: int, label: str = "page") -> Block:
    """Pagination for multi-part content (PDF pages, sheets, tables): 0-based page of pages."""
    return {"type": "nav", "page": page, "pages": pages, "label": label}


def error(message: str) -> Block:
    return {"type": "error", "message": message[:1000]}


def cursor(offset: int, count: int, total: int, more: bool, query: str, table: str = "") -> Block:
    """Row window of a database view (T-051a): rows offset..offset+count of total (-1 = unknown).

    query echoes the analyst's SELECT (empty = the table page), table names the shown table.
    """
    return {"type": "cursor", "offset": offset, "count": count, "total": total, "more": more,
            "query": query, "table": table[:MAX_CELL]}
