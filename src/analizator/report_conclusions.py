"""Explicit examiner conclusions, with source references bounded to the exported report."""
from typing import Any

from analizator.timeutil import to_iso


def conclusion_blocks(notes: list[dict[str, Any]], evidence: list[dict[str, Any]],
                      artifacts: list[dict[str, Any]], tz: str | None) -> list[tuple[Any, ...]]:
    conclusions = [n for n in notes if n.get("limitations") is not None]
    if not conclusions:
        return []
    evidence_by_id = {str(row["id"]): row for row in evidence}
    artifacts_by_id = {str(row["id"]): row for row in artifacts}
    out: list[tuple[Any, ...]] = [
        ("h2", "Examiner conclusions"),
        ("p", "These are explicitly recorded human interpretations, not tool alerts. "
              "A source reference identifies a case record; it does not by itself verify the conclusion.", ""),
    ]
    for note in conclusions:
        kind, ident = note["target_type"], note["target"]
        if kind == "artifact" and (artifact := artifacts_by_id.get(ident)):
            source = f"Artifact #{ident} ({artifact['module']}/{artifact['kind']}): {artifact['source_path']}"
        elif kind == "evidence" and (item := evidence_by_id.get(ident)):
            source = f"Evidence #{ident}: {item['path']}"
        else:
            source = f"{kind.capitalize()} #{ident} (source not included in this report)"
        recorded = to_iso(note["created_ns"], tz)
        out.extend([
            ("p", f"Conclusion #{note['id']} | Recorded by: {note['author']} | {recorded}", ""),
            ("p", f"Conclusion: {note['body']}", ""),
            ("p", f"Source: {source}", ""),
            ("p", f"Limitations: {note['limitations']}", ""),
        ])
    return out
