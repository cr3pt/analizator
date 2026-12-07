# FILE: src/analizator/report_model.py
"""Report content as renderer-neutral blocks (T-019, T-019b), shared by the HTML and PDF reports.

Block: ("h1"|"h2", text) | ("p", text, css_class) | ("table", headers, rows, row_classes).
Values are raw (possibly hostile) text; each renderer escapes them for its own format.
"""
from collections import Counter
from typing import Any

from analizator import __version__
from analizator.audit import VerifyResult
from analizator.detect.attack import summarize
from analizator.timeutil import to_iso

Block = tuple[Any, ...]


def _ts(ns: int | None, tz: str | None) -> str:
    return "" if ns is None else to_iso(ns, tz)


def details(data: dict[str, Any]) -> str:
    return "; ".join(f"{k}={v}" for k, v in sorted(data.items()) if k != "severity")[:1000]


def audit_line(v: VerifyResult) -> tuple[str, str]:
    if v.ok:
        return "ok", f"Audit chain OK: {v.entries} entries, head {v.head}"
    return "bad", f"AUDIT CHAIN BROKEN at line {v.line}: {v.error} ({v.entries} valid entries before it)"


def blocks(*, case_name: str, examiner: str, generated_ns: int, evidence: list[dict[str, Any]],
           artifacts: list[dict[str, Any]], notes: list[dict[str, Any]], bookmarks: list[dict[str, Any]],
           audit: list[dict[str, Any]], verify: VerifyResult, tz: str | None = None,
           max_rows: int = 10_000, tags: list[dict[str, Any]] | None = None) -> list[Block]:
    sev = Counter(str(a["data"].get("severity", "-")) for a in artifacts)
    by_kind = Counter((a["module"], a["kind"]) for a in artifacts)
    arts = sorted(artifacts, key=lambda a: (a["timestamp_ns"] is None, a["timestamp_ns"] or 0, a["id"]))
    shown = arts[:max_rows]
    kind, line = audit_line(verify)
    return [
        ("h1", f"Case report: {case_name}"),
        ("table", ["Generated", "Examiner", "Tool", "Time zone"],
         [[_ts(generated_ns, tz), examiner, f"analizator {__version__}", tz or "UTC"]], []),
        ("h2", "Chain of custody"), ("p", line, kind),
        ("h2", "Evidence"),
        ("table", ["#", "Path", "Format", "Size", "MD5", "SHA-1", "SHA-256", "Added"],
         [[e["id"], e["path"], e["format"], e["size"], e["md5"], e["sha1"], e["sha256"],
           _ts(e["added_ns"], tz)] for e in evidence], []),
        ("h2", "Findings summary"),
        ("table", ["Severity", "Count"], sorted(sev.items()), []),
        ("table", ["Module", "Kind", "Count"], [[m, k, n] for (m, k), n in sorted(by_kind.items())], []),
        ("h2", "MITRE ATT&CK"),
        ("table", ["Technique", "Name", "Tactics", "Findings", "Max severity", "Examples"],
         [[r["id"], r["name"], ", ".join(r["tactics"]), r["count"], r["max_severity"], "; ".join(r["examples"])]
          for r in summarize(artifacts)], []),
        ("h2", f"Artifacts ({len(shown)} of {len(arts)}, by time)"),
        ("table", ["Time", "Severity", "Module", "Kind", "Source", "ATT&CK", "Details"],
         [[_ts(a["timestamp_ns"], tz), a["data"].get("severity", ""), a["module"], a["kind"], a["source_path"],
           ", ".join(a["attack"]), details(a["data"])] for a in shown],
         [f"sev-{a['data'].get('severity', '')}" for a in shown]),
        ("h2", "Notes"),
        ("table", ["Created", "Author", "Target", "Note"],
         [[_ts(n["created_ns"], tz), n["author"], f"{n['target_type']}:{n['target']}", n["body"]] for n in notes], []),
        ("h2", "Tags"),
        ("table", ["Tag", "Target"], [[t["name"], f"{t['target_type']}:{t['target']}"] for t in tags or []], []),
        ("h2", "Bookmarks"),
        ("table", ["Created", "Evidence", "Path", "Comment"],
         [[_ts(b["created_ns"], tz), b["evidence_id"], b["path"], b["comment"]] for b in bookmarks], []),
        ("h2", "Audit log"),
        ("table", ["Time", "Actor", "Action", "Target", "SHA-256"],
         [[_ts(e["ts_ns"], tz), e["actor"], e["action"], e["target"], e.get("sha256")] for e in audit], []),
    ]
