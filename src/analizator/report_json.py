"""Versioned JSON rendering of the same selected case report as HTML and PDF."""
import json
from typing import Any

from analizator import report_model


def build_json(**kw: Any) -> str:
    audit = kw["verify"]
    blocks = []
    for kind, *value in report_model.blocks(**kw):
        if kind in ("h1", "h2"):
            blocks.append({"type": "heading", "level": int(kind[1]), "text": value[0]})
        elif kind == "p":
            blocks.append({"type": "paragraph", "text": value[0], "style": value[1]})
        elif kind == "table":
            blocks.append({"type": "table", "headers": value[0], "rows": value[1], "row_styles": value[2]})
        else:
            raise ValueError(f"Unknown report block: {kind}")
    return json.dumps({
        "schema": "analizator.case-report",
        "version": 1,
        "scope": "case_report",
        "audit_integrity": {"status": "ok" if audit.ok else "broken", "verified_entries": audit.entries,
                            "head": audit.head, "error_line": audit.line},
        "blocks": blocks,
    }, ensure_ascii=True, indent=2) + "\n"
