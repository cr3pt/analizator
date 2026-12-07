# FILE: src/analizator/report.py
"""Self-contained HTML case report (T-019): evidence, audit-chain status, artifacts, notes.

Every value can come from evidence, so all text is HTML-escaped and control characters are made
visible. The page has no scripts and a CSP that blocks everything but inline styles, so it is
safe to open; "Print to PDF" in a browser gives the PDF variant.
"""
import html
from collections import Counter
from collections.abc import Iterable, Sequence
from typing import Any

from analizator import __version__
from analizator.audit import VerifyResult
from analizator.detect.attack import summarize
from analizator.timeutil import to_iso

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


def _ts(ns: int | None, tz: str | None) -> str:
    return "" if ns is None else to_iso(ns, tz)


def table(headers: Sequence[str], rows: Iterable[Sequence[Any]], row_class: Sequence[str] = ()) -> str:
    head = "".join(f"<th>{esc(h)}</th>" for h in headers)
    body = []
    for i, r in enumerate(rows):
        cls = f' class="{esc(row_class[i])}"' if i < len(row_class) and row_class[i] else ""
        body.append(f"<tr{cls}>" + "".join(f"<td>{esc(c)}</td>" for c in r) + "</tr>")
    return f"<table><thead><tr>{head}</tr></thead><tbody>{''.join(body)}</tbody></table>"


def _details(data: dict[str, Any]) -> str:
    return "; ".join(f"{k}={v}" for k, v in sorted(data.items()) if k != "severity")[:1000]


def _audit_status(v: VerifyResult) -> str:
    if v.ok:
        return f'<p class="ok">Audit chain OK: {v.entries} entries, head <code>{esc(v.head)}</code></p>'
    return (f'<p class="bad">AUDIT CHAIN BROKEN at line {esc(v.line)}: {esc(v.error)} '
            f"({v.entries} valid entries before it)</p>")


def build_html(*, case_name: str, examiner: str, generated_ns: int, evidence: list[dict[str, Any]],
               artifacts: list[dict[str, Any]], notes: list[dict[str, Any]],
               bookmarks: list[dict[str, Any]], audit: list[dict[str, Any]], verify: VerifyResult,
               tz: str | None = None, max_rows: int = 10_000) -> str:
    sev = Counter(str(a["data"].get("severity", "-")) for a in artifacts)
    by_kind = Counter((a["module"], a["kind"]) for a in artifacts)
    arts = sorted(artifacts, key=lambda a: (a["timestamp_ns"] is None, a["timestamp_ns"] or 0, a["id"]))
    shown = arts[:max_rows]
    parts = [
        f"<h1>Case report: {esc(case_name)}</h1>",
        table(["Generated", "Examiner", "Tool", "Time zone"],
              [[_ts(generated_ns, tz), examiner, f"analizator {__version__}", tz or "UTC"]]),
        "<h2>Chain of custody</h2>", _audit_status(verify),
        "<h2>Evidence</h2>",
        table(["#", "Path", "Format", "Size", "MD5", "SHA-1", "SHA-256", "Added"],
              [[e["id"], e["path"], e["format"], e["size"], e["md5"], e["sha1"], e["sha256"],
                _ts(e["added_ns"], tz)] for e in evidence]),
        "<h2>Findings summary</h2>",
        table(["Severity", "Count"], sorted(sev.items())),
        table(["Module", "Kind", "Count"], [[m, k, n] for (m, k), n in sorted(by_kind.items())]),
        f"<h2>Artifacts ({len(shown)} of {len(arts)}, by time)</h2>",
        table(["Time", "Severity", "Module", "Kind", "Source", "ATT&CK", "Details"],
              [[_ts(a["timestamp_ns"], tz), a["data"].get("severity", ""), a["module"], a["kind"],
                a["source_path"], ", ".join(a["attack"]), _details(a["data"])] for a in shown],
              [f"sev-{a['data'].get('severity', '')}" for a in shown]),
        "<h2>MITRE ATT&amp;CK</h2>",
        table(["Technique", "Name", "Tactics", "Findings", "Max severity", "Examples"],
              [[r["id"], r["name"], ", ".join(r["tactics"]), r["count"], r["max_severity"],
                "; ".join(r["examples"])] for r in summarize(artifacts)]),
        "<h2>Notes</h2>",
        table(["Created", "Author", "Target", "Note"],
              [[_ts(n["created_ns"], tz), n["author"], f"{n['target_type']}:{n['target']}", n["body"]]
               for n in notes]),
        "<h2>Bookmarks</h2>",
        table(["Created", "Evidence", "Path", "Comment"],
              [[_ts(b["created_ns"], tz), b["evidence_id"], b["path"], b["comment"]] for b in bookmarks]),
        "<h2>Audit log</h2>",
        table(["Time", "Actor", "Action", "Target", "SHA-256"],
              [[_ts(e["ts_ns"], tz), e["actor"], e["action"], e["target"], e.get("sha256")] for e in audit]),
    ]
    return ("<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            f'<meta http-equiv="Content-Security-Policy" content="{CSP}">'
            f"<title>{esc(case_name)}</title><style>{CSS}</style></head><body>"
            + "\n".join(parts) + "</body></html>")
