# FILE: src/analizator/report.py
"""Self-contained HTML case report (T-019): evidence, audit-chain status, artifacts, notes.

Every value can come from evidence, so all text is HTML-escaped and control characters are made
visible. The page has no scripts and a CSP that blocks everything but inline styles, so it is
safe to open. Content comes from report_model.blocks(); report_pdf renders the same blocks as PDF.
"""
import html
from collections.abc import Iterable, Sequence
from typing import Any

from analizator import report_model

CSS = """
body{font:13px/1.4 -apple-system,Segoe UI,Helvetica,Arial,sans-serif;margin:24px;color:#111}
h1{font-size:20px}h2{font-size:16px;margin-top:28px;border-bottom:1px solid #ccc}
table{border-collapse:collapse;width:100%;margin:8px 0}td,th{border:1px solid #ddd;padding:3px 6px;
vertical-align:top;text-align:left;word-break:break-all}th{background:#f3f3f3}
.ok{color:#0a6b0a}.bad{color:#b00020;font-weight:bold}.sev-high{background:#fde2e2}
.sev-medium{background:#fff4d6}code{font-family:Menlo,Consolas,monospace;font-size:12px}
@media print{body{margin:0}h2{break-after:avoid}tr{break-inside:avoid}}
"""
CSP = "default-src 'none'; style-src 'unsafe-inline'"


def esc(v: Any) -> str:
    s = "" if v is None else str(v)
    s = "".join(c if c.isprintable() or c in "\n\t" else f"\\u{ord(c):04x}" for c in s)
    return html.escape(s, quote=True)


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]], row_class: Sequence[str] = ()) -> str:
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = []
    for i, r in enumerate(rows):
        cls = f' class="{esc(row_class[i])}"' if i < len(row_class) and row_class[i] else ""
        body.append(f"<tr{cls}>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def build_html(**kw: Any) -> str:
    """Same keyword arguments as report_model.blocks()."""
    out = []
    for b in report_model.blocks(**kw):
        if b[0] in ("h1", "h2"):
            out.append(f"<{b[0]}>{esc(b[1])}</{b[0]}>")
        elif b[0] == "p":
            out.append(f'<p class="{esc(b[2])}">{esc(b[1])}</p>')
        else:
            out.append(table(b[1], b[2], b[3]))
    title = esc(kw["case_name"])
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
            f"<title>{title}</title><style>{CSS}</style></head><body>"
            + "\n".join(out) + "</body></html>")
