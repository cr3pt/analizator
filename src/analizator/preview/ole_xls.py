# FILE: src/analizator/preview/ole_xls.py
"""Excel 97-2003 (.xls, BIFF8) sheets through xlrd (T-044f): cached values only, never computed."""
import io
import struct
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import MAX_COLS, MAX_ROWS, Block
from analizator.preview.ooxml_xlsx import col_name

STATES = {0: "visible", 1: "hidden", 2: "veryHidden"}


def boundsheets(workbook: bytes) -> list[tuple[str, int, int]]:
    """(name, state, type) of every BOUNDSHEET record; type 1 = Excel 4.0 macro sheet."""
    out: list[tuple[str, int, int]] = []
    pos = 0
    while pos + 4 <= len(workbook) and len(out) < 1000:
        rid, size = struct.unpack("<HH", workbook[pos:pos + 4])
        rec = workbook[pos + 4:pos + 4 + size]
        pos += 4 + size
        if rid == 0x0085 and len(rec) >= 8:
            n, flag = rec[6], rec[7]
            raw = rec[8:8 + (2 * n if flag & 1 else n)]
            name = raw.decode("utf-16-le" if flag & 1 else "latin-1", errors="replace")
            out.append((name, rec[4] & 3, rec[5]))
        elif rid == 0x000A and out:  # EOF of the workbook globals
            break
    return out


def xls_blocks(data: bytes, workbook: bytes, page: int, found: list[dict[str, str]]) -> list[Block]:
    sheets = boundsheets(workbook)
    for name, state, typ in sheets:
        if typ == 1:
            found.append(blocks.finding("high", "xlm_macros", f"Excel 4.0 macro sheet: {name}", "Workbook"))
        if state:
            found.append(blocks.finding("medium", f"sheet_{STATES.get(state, state)}", f"hidden sheet: {name}",
                                        "Workbook"))
    out: list[Block] = [blocks.table("Sheets", ["#", "Name", "State", "Type"],
                                     [[i + 1, n, STATES.get(s, s), {0: "worksheet", 1: "macro", 2: "chart",
                                                                    6: "VBA module"}.get(t, t)]
                                      for i, (n, s, t) in enumerate(sheets)])]
    try:
        import xlrd

        book = xlrd.open_workbook(file_contents=data, on_demand=True, logfile=io.StringIO())
    except ImportError:
        return [*out, {"type": "error", "message": "sheet view needs xlrd (reinstall analizator)"}]
    except Exception as exc:  # noqa: BLE001 - xlrd raises many types on hostile BIFF
        return [*out, {"type": "error", "message": f"xlrd cannot read the workbook: {exc}"[:500]}]
    names = book.sheet_names()
    if not names:
        return out
    index = min(page, len(names) - 1)
    out.append(blocks.nav(index, len(names), "sheet"))
    try:
        sh = book.sheet_by_index(index)
        width, height = min(sh.ncols, MAX_COLS), min(sh.nrows, MAX_ROWS)
        rows: list[list[Any]] = [[r + 1, *(sh.cell_value(r, c) for c in range(width))] for r in range(height)]
        out.append(blocks.table(f"Sheet: {names[index]} (cached values, nothing recalculated)",
                                ["#", *(col_name(c) for c in range(width))], rows,
                                sh.nrows > MAX_ROWS or sh.ncols > MAX_COLS))
    except Exception as exc:  # noqa: BLE001
        out.append({"type": "error", "message": f"sheet {names[index]!r}: {exc}"[:500]})
    return out
