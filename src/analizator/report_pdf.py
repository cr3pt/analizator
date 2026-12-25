# FILE: src/analizator/report_pdf.py
"""PDF case report without a browser (T-019b): the report_model blocks drawn with base-14 Courier.

Pure Python, offline, no external renderer touches evidence text. Text is WinAnsi (cp1252);
anything else, including control characters, is written as a visible \\uXXXX escape, so no
character from the evidence is lost or interpreted. No scripts, links or actions are emitted.
"""
import zlib
from collections.abc import Sequence
from typing import Any

from analizator import report_model

PAGE_W, PAGE_H, MARGIN = 842.0, 595.0, 36.0  # A4 landscape
SIZE, LEAD = 7.0, 8.4
CHAR_W = 0.6 * SIZE  # Courier advance width
MAX_COL, MIN_COL, MAX_CELL_LINES = 70, 6, 40
FILL = {"sev-high": "0.99 0.89 0.89", "sev-medium": "1 0.96 0.84"}
HEAD = {"h1": 13.0, "h2": 10.0}


def pdf_text(v: Any) -> bytes:
    out = []
    for c in "" if v is None else str(v):
        try:
            ok = c.isprintable() and len(c.encode("cp1252")) == 1
        except UnicodeEncodeError:
            ok = False
        out.append(c if ok else f"\\u{ord(c):04x}")
    raw = "".join(out).encode("cp1252")
    return b"(" + raw.replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)") + b")"


def _wrap(text: str, width: int, *, cap_cell: bool = True) -> list[str]:
    lines = [text[i : i + width] for i in range(0, len(text), width)] or [""]
    return lines[:MAX_CELL_LINES - 1] + ["..."] if cap_cell and len(lines) > MAX_CELL_LINES else lines


def col_widths(headers: Sequence[str], rows: Sequence[Sequence[Any]], total: int) -> list[int]:
    nat = [min(MAX_COL, max([len(str(h))] + [len(str(r[i] if r[i] is not None else "")) for r in rows]))
           for i, h in enumerate(headers)]
    avail = total - 3 * (len(headers) - 1)
    if sum(nat) <= avail:
        return [max(MIN_COL, n) for n in nat]
    scale = avail / sum(nat)
    return [max(MIN_COL, int(n * scale)) for n in nat]


class _Pages:
    def __init__(self) -> None:
        self.pages: list[list[bytes]] = []
        self.y = 0.0
        self.new()

    def new(self) -> None:
        self.pages.append([])
        self.y = PAGE_H - MARGIN

    def need(self, h: float) -> bool:
        if self.y - h < MARGIN:
            self.new()
            return True
        return False

    def text(self, x: float, s: str, font: str = "F1", size: float = SIZE) -> None:
        self.pages[-1].append(b"BT /%s %.1f Tf %.2f %.2f Td %s Tj ET" % (font.encode(), size, x, self.y, pdf_text(s)))

    def fill(self, h: float, rgb: str) -> None:
        self.pages[-1].append(f"{rgb} rg {MARGIN:.2f} {self.y - h + SIZE:.2f} {PAGE_W - 2 * MARGIN:.2f} {h:.2f} re f 0 g"
                              .encode())

    def rule(self) -> None:
        self.pages[-1].append(f"0.6 G {MARGIN:.2f} {self.y + LEAD - SIZE - 1:.2f} m {PAGE_W - MARGIN:.2f} "
                              f"{self.y + LEAD - SIZE - 1:.2f} l S".encode())


def _row(p: _Pages, cells: Sequence[Any], widths: list[int], font: str, fill: str | None) -> None:
    wrapped = [_wrap("" if c is None else str(c), w) for c, w in zip(cells, widths, strict=True)]
    height = LEAD * max(len(w) for w in wrapped)
    if fill:
        p.fill(height, fill)
    for n in range(max(len(w) for w in wrapped)):
        x = MARGIN
        for lines, w in zip(wrapped, widths, strict=True):
            if n < len(lines):
                p.text(x, lines[n], font)
            x += (w + 3) * CHAR_W
        p.y -= LEAD


def _table(p: _Pages, headers: Sequence[str], rows: Sequence[Sequence[Any]], classes: Sequence[str]) -> None:
    widths = col_widths(headers, rows, int((PAGE_W - 2 * MARGIN) / CHAR_W))
    p.need(2 * LEAD)
    _row(p, headers, widths, "F2", None)
    p.rule()
    for i, r in enumerate(rows):
        lines = max(len(_wrap("" if c is None else str(c), w)) for c, w in zip(r, widths, strict=True))
        if p.need(LEAD * (lines + 1)):
            _row(p, headers, widths, "F2", None)
            p.rule()
        _row(p, r, widths, "F1", FILL.get(classes[i]) if i < len(classes) else None)
    p.y -= LEAD / 2


def render(blocks: list[report_model.Block]) -> list[list[bytes]]:
    p = _Pages()
    for b in blocks:
        if b[0] in HEAD:
            p.need(HEAD[b[0]] * 3)
            p.y -= HEAD[b[0]] * 0.6
            p.text(MARGIN, b[1], "F2", HEAD[b[0]])
            p.y -= HEAD[b[0]] * 1.2
        elif b[0] == "p":
            for line in _wrap(str(b[1]), int((PAGE_W - 2 * MARGIN) / CHAR_W), cap_cell=False):
                p.need(LEAD)
                p.text(MARGIN, line, "F2" if b[2] == "bad" else "F1")
                p.y -= LEAD
        else:
            _table(p, b[1], b[2], b[3])
    return p.pages


def write_pdf(pages: list[list[bytes]], title: str) -> bytes:
    objs: list[bytes] = [b"<< /Type /Catalog /Pages 2 0 R >>", b"",
                         b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>",
                         b"<< /Type /Font /Subtype /Type1 /BaseFont /Courier-Bold /Encoding /WinAnsiEncoding >>",
                         b"<< /Producer (analizator) /Title " + pdf_text(title) + b" >>"]
    kids = []
    for n, ops in enumerate(pages, 1):
        footer = b"BT /F1 6 Tf %.2f 20 Td %s Tj ET" % (MARGIN, pdf_text(f"{title} - page {n}/{len(pages)}"))
        stream = zlib.compress(b"\n".join([*ops, footer]))
        objs.append(b"<< /Length %d /Filter /FlateDecode >>\nstream\n" % len(stream) + stream + b"\nendstream")
        objs.append(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R "
                    b"/Resources << /Font << /F1 3 0 R /F2 4 0 R >> >> >>" % (PAGE_W, PAGE_H, len(objs)))
        kids.append(b"%d 0 R" % len(objs))
    objs[1] = b"<< /Type /Pages /Kids [" + b" ".join(kids) + b"] /Count %d >>" % len(kids)
    out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
    xref = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    out += b"trailer\n<< /Size %d /Root 1 0 R /Info 5 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (len(objs) + 1, xref)
    return bytes(out)


def build_pdf(**kw: Any) -> bytes:
    """Same keyword arguments as report_model.blocks()."""
    return write_pdf(render(report_model.blocks(**kw)), f"Case report: {kw['case_name']}")
