# FILE: src/analizator/preview/ooxml_xlsx.py
"""XLSX sheets for the Office preview (T-044e): cached cell values only, formulas as text."""
import re
from typing import Any

from analizator.preview import blocks
from analizator.preview.blocks import MAX_COLS, MAX_ROWS, Block
from analizator.preview.zipxml import Package, attr, local, rels, resolve

CELL_RE = re.compile(r"([A-Z]{1,3})(\d{1,7})$")
MAX_FORMULAS = 5000


def col_index(letters: str) -> int:
    n = 0
    for ch in letters:
        n = n * 26 + ord(ch) - 64
    return n - 1


def col_name(i: int) -> str:
    s = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        s = chr(65 + r) + s
    return s


def _text(el: Any) -> str:
    return "".join(t.text or "" for t in el.iter() if local(t.tag) == "t")


def shared_strings(pkg: Package, wb_part: str) -> list[str]:
    for _, typ, target, ext in rels(pkg, wb_part):
        if typ == "sharedStrings" and not ext:
            root = pkg.xml(resolve(wb_part, target))
            return [] if root is None else [_text(si) for si in root if local(si.tag) == "si"]
    return []


def _value(c: Any, strings: list[str]) -> Any:
    t = attr(c, "t")
    v = next((x.text for x in c if local(x.tag) == "v"), None)
    if t == "inlineStr":
        return _text(c)
    if v is None:
        return None
    if t == "s":
        return strings[int(v)] if v.isdigit() and int(v) < len(strings) else f"#STRING?{v}"
    if t == "b":
        return v == "1"
    if t in ("str", "e"):
        return v
    try:
        return int(v) if re.fullmatch(r"-?\d{1,15}", v) else float(v)
    except ValueError:
        return v


def sheet_rows(root: Any, strings: list[str]) -> tuple[list[str], list[list[Any]], list[list[str]], bool]:
    rows: dict[int, dict[int, Any]] = {}
    formulas: list[list[str]] = []
    width, truncated = 0, False
    for c in root.iter():
        if local(c.tag) != "c":
            continue
        m = CELL_RE.match(attr(c, "r"))
        if m is None:
            continue
        col, row = col_index(m.group(1)), int(m.group(2)) - 1
        if col >= MAX_COLS or row >= MAX_ROWS:
            truncated = True
            continue
        f = next((x.text for x in c if local(x.tag) == "f"), None)
        if f and len(formulas) < MAX_FORMULAS:
            formulas.append([attr(c, "r"), "=" + f])
        rows.setdefault(row, {})[col] = _value(c, strings)
        width = max(width, col + 1)
    height = max(rows) + 1 if rows else 0
    table = [[r + 1, *(rows.get(r, {}).get(c) for c in range(width))] for r in range(height)]
    return ["#", *(col_name(c) for c in range(width))], table, formulas, truncated


def workbook(pkg: Package, part: str, page: int, found: list[dict[str, str]]) -> list[Block]:
    root = pkg.xml(part)
    if root is None:
        return [{"type": "error", "message": "workbook part is missing or unreadable"}]
    targets = {rid: resolve(part, t) for rid, _, t, ext in rels(pkg, part) if not ext}
    sheets = [(attr(s, "name"), attr(s, "state") or "visible", targets.get(attr(s, "id"), ""))
              for s in root.iter() if local(s.tag) == "sheet"]
    for name, state, _ in sheets:
        if state != "visible":
            found.append(blocks.finding("medium", f"sheet_{state}", f"{state} sheet: {name}", part))
    for dn in root.iter():
        if local(dn.tag) == "definedName" and attr(dn, "name").lower().startswith(("_xlnm.auto_open", "auto_open")):
            found.append(blocks.finding("high", "auto_open", f"Auto_Open defined name: {dn.text or ''}", part))
    out: list[Block] = [blocks.table("Sheets", ["#", "Name", "State", "Part"],
                                     [[i + 1, n, s, p] for i, (n, s, p) in enumerate(sheets)])]
    if not sheets:
        return out
    index = min(page, len(sheets) - 1)
    name, _, target = sheets[index]
    out.append(blocks.nav(index, len(sheets), "sheet"))
    sheet = pkg.xml(target) if target else None
    if sheet is None:
        out.append({"type": "error", "message": f"sheet {name!r} is not readable"})
        return out
    cols, rows, formulas, truncated = sheet_rows(sheet, shared_strings(pkg, part))
    out.append(blocks.table(f"Sheet: {name} (cached values, nothing recalculated)", cols, rows, truncated))
    if formulas:
        out.append(blocks.table(f"Formulas in {name} (text only)", ["Cell", "Formula"], formulas))
    return out
