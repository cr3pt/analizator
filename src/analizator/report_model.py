# FILE: src/analizator/report_model.py
"""Report content as renderer-neutral blocks (T-019, T-019b), shared by the HTML and PDF reports.

Block: ("h1"|"h2", text) | ("p", text, css_class) | ("table", headers, rows, row_classes).
Values are raw (possibly hostile) text; each renderer escapes them for its own format.
"""
import json
from collections import Counter
from typing import Any

from analizator import __version__
from analizator.audit import VerifyResult
from analizator.detect.attack import summarize
from analizator.report_conclusions import conclusion_blocks
from analizator.report_parameters import scan_parameter_blocks, scan_warning_blocks
from analizator.timeutil import to_iso

Block = tuple[Any, ...]


def _ts(ns: int | None, tz: str | None) -> str | None:
    return None if ns is None else to_iso(ns, tz)


def details(data: dict[str, Any]) -> str:
    return "; ".join(f"{k}={v}" for k, v in sorted(data.items()) if k != "severity")[:1000]


def audit_line(v: VerifyResult) -> tuple[str, str]:
    if v.ok:
        return "ok", f"Audit chain OK: {v.entries} entries, head {v.head}"
    return "bad", f"AUDIT CHAIN BROKEN at line {v.line}: {v.error} ({v.entries} valid entries before it)"


def _ad1_blocks(arts: list[dict[str, Any]], max_rows: int) -> list[Block]:
    hits = [a for a in arts if a["module"] == "detect.hashlist" and a["kind"] == "ad1_hash_match"]
    if hits:
        hits.sort(key=lambda a: a["data"].get("disposition") != "bad")
        rows = []
        for hit in hits[:max_rows]:
            d = hit["data"]
            rows.append([hit["source_path"], d.get("name"), d.get("disposition"), d.get("algo"),
                         d.get("digest"), d.get("list"), d.get("label"), d.get("database")])
        return [
            ("h2", f"AD1 hash matches ({len(rows)} of {len(hits)})"),
            ("table", ["Stream", "Name", "Disposition", "Algorithm", "Digest", "List", "Label", "Database"],
             rows, []),
        ]
    return []


def blocks(*, case_name: str, examiner: str, generated_ns: int, evidence: list[dict[str, Any]],
           artifacts: list[dict[str, Any]], notes: list[dict[str, Any]], bookmarks: list[dict[str, Any]],
           audit: list[dict[str, Any]], verify: VerifyResult, tz: str | None = None,
           max_rows: int = 10_000, tags: list[dict[str, Any]] | None = None,
           llm: list[dict[str, Any]] | None = None) -> list[Block]:
    sev = Counter(str(a["data"].get("severity", "-")) for a in artifacts)
    by_kind = Counter((a["module"], a["kind"]) for a in artifacts)
    arts = sorted(artifacts, key=lambda a: (a["timestamp_ns"] is None, a["timestamp_ns"] or 0, a["id"]))
    shown = arts[:max_rows]
    kind, line = audit_line(verify)
    out: list[Block] = [
        ("h1", f"Case report: {case_name}"),
        ("table", ["Generated", "Examiner", "Tool", "Time zone", "Artifact row limit", "LLM included"],
         [[_ts(generated_ns, tz), examiner, f"analizator {__version__}", tz or "UTC", max_rows,
           "Yes" if llm is not None else "No"]], []),
        ("h2", "Chain of custody"), ("p", line, kind),
        *(scan_parameter_blocks(audit, verify.entries, tz, max_rows) if verify.ok else [
            ("h2", "Recorded disk scan parameters"),
            ("p", "Not shown because the audit chain did not verify.", "bad"),
        ]),
        *(scan_warning_blocks(audit, verify.entries, tz) if verify.ok else []),
        ("h2", "Evidence"),
        ("table", ["#", "Path", "Format", "Size", "MD5", "SHA-1", "SHA-256", "Added"],
         [[e["id"], e["path"], e["format"], e["size"], e["md5"], e["sha1"], e["sha256"],
           _ts(e["added_ns"], tz)] for e in evidence], []),
        *([("p", "AD1 checksums in Evidence cover the physical segment files, including their headers. "
               "They do not verify the FTK Imager logical image checksum.", "")]
          if any(e["format"] == "ad1" for e in evidence) else []),
        ("h2", "Findings summary"),
        ("table", ["Severity", "Count"], sorted(sev.items()), []),
        ("table", ["Module", "Kind", "Count"], [[m, k, n] for (m, k), n in sorted(by_kind.items())], []),
        ("h2", "MITRE ATT&CK"),
        ("table", ["Technique", "Name", "Tactics", "Findings", "Max severity", "Examples"],
         [[r["id"], r["name"], ", ".join(r["tactics"]), r["count"], r["max_severity"], "; ".join(r["examples"])]
          for r in summarize(artifacts)], []),
        *_ad1_blocks(arts, max_rows),
        ("h2", f"Artifacts ({len(shown)} of {len(arts)}, by time)"),
        ("p", "Recorded tool output, including alerts, is not an examiner conclusion.", ""),
        ("table", ["#", "Time", "Severity", "Module", "Kind", "Source", "ATT&CK", "Details"],
         [[a["id"], _ts(a["timestamp_ns"], tz), a["data"].get("severity", ""), a["module"], a["kind"], a["source_path"],
           ", ".join(a["attack"]), details(a["data"])] for a in shown],
         [f"sev-{a['data'].get('severity', '')}" for a in shown]),
        *conclusion_blocks(notes, evidence, shown, tz),
        ("h2", "Notes"),
        ("table", ["Created", "Author", "Target", "Note"],
         [[_ts(n["created_ns"], tz), n["author"], f"{n['target_type']}:{n['target']}", n["body"]]
          for n in notes if n.get("limitations") is None], []),
        ("h2", "Tags"),
        ("table", ["Tag", "Target"], [[t["name"], f"{t['target_type']}:{t['target']}"] for t in tags or []], []),
        ("h2", "Bookmarks"),
        ("table", ["Created", "Evidence", "Path", "Comment"],
         [[_ts(b["created_ns"], tz), b["evidence_id"], b["path"], b["comment"]] for b in bookmarks], []),
        ("h2", "Audit log"),
        ("table", ["Time", "Actor", "Action", "Target", "SHA-256"],
         [[_ts(e["ts_ns"], tz), e["actor"], e["action"], e["target"], e.get("sha256")] for e in audit], []),
    ]
    if llm is not None:
        out[-2:-2] = llm_blocks(llm, tz)
    return out


LLM_WARNING = ("Text below was generated by a local language model from records of this case "
               "(--include-llm). It is a lead for the examiner, NOT evidence and NOT a finding: every "
               "statement must be checked against the cited records. Prompt and reply are kept whole "
               "in the case database (table llm_answers) and hashed in the audit log (llm_query).")


def _llm_text(doc: dict[str, Any]) -> str:
    parts = [str(doc.get("answer", ""))]
    for c in doc.get("claims") or []:
        mark = ", ".join(c.get("refs") or []) if c.get("verified") else "UNVERIFIED"
        parts.append(f"- {c.get('text', '')} [{mark}]")
    for t in doc.get("attack") or []:
        parts.append(f"- {t.get('tid')} {t.get('name')}: {t.get('reason', '')}")
    return "\n".join(parts)[:8000]


def llm_blocks(rows: list[dict[str, Any]], tz: str | None) -> list[Block]:
    """LLM answers (T-045f): only on request, clearly marked, with model and hashes."""
    table = []
    for r in rows:
        doc = json.loads(r["answer_json"])
        removed = ", ".join((doc.get("dropped_refs") or []) + (doc.get("dropped_tids") or []))
        table.append([r["id"], _ts(r["created_ns"], tz), r["task"], r["question"] or "", r["model"],
                      r["endpoint"], _llm_text(doc), removed, r["prompt_sha256"], r["reply_sha256"]])
    return [("h2", "LLM assistant (generated text, not evidence)"), ("p", LLM_WARNING, "bad"),
            ("table", ["#", "Time", "Task", "Question", "Model", "Endpoint", "Answer",
                       "Removed refs", "Prompt SHA-256", "Reply SHA-256"], table, [])]
