"""Explicit examiner conclusions, with source references bounded to the exported report."""
import hashlib
from typing import Any

from analizator.timeutil import to_iso


def _source_locator(artifact: dict[str, Any], evidence: dict[str, dict[str, Any]]) -> str | None:
    if (artifact["module"], artifact["kind"]) != ("windows.evtx", "evtx_event"):
        return None
    data = artifact["data"]
    origin = data.get("scan_origin")
    origin = origin if isinstance(origin, dict) else {}
    ident = origin.get("evidence_id")
    item = evidence.get(str(ident)) if type(ident) is int else None
    # Match the saved registration and exact path fingerprint, never a basename.
    found = item is not None and hashlib.sha256(
        item["path"].encode("utf-8", "surrogatepass")).hexdigest() == origin.get("path_key")

    def number(value: object) -> str:
        return str(value) if type(value) is int and value >= 0 else "not recorded"

    registration = f"#{ident}" if found else "not recorded"
    return (f"EVTX locator: evidence {registration}; partition {number(origin.get('partition'))}; "
            f"record {number(data.get('record_id'))}; file byte offset {number(data.get('record_offset'))}.")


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
        locator = None
        if kind == "artifact" and (artifact := artifacts_by_id.get(ident)):
            source = f"Artifact #{ident} ({artifact['module']}/{artifact['kind']}): {artifact['source_path']}"
            locator = _source_locator(artifact, evidence_by_id)
        elif kind == "evidence" and (item := evidence_by_id.get(ident)):
            source = f"Evidence #{ident}: {item['path']}"
        else:
            source = f"{kind.capitalize()} #{ident} (source not included in this report)"
        recorded = to_iso(note["created_ns"], tz)
        out.extend([
            ("p", f"Conclusion #{note['id']} | Recorded by: {note['author']} | {recorded}", ""),
            ("p", f"Conclusion: {note['body']}", ""),
            ("p", f"Source: {source}", ""),
            *([("p", locator, "")] if locator else []),
            ("p", f"Limitations: {note['limitations']}", ""),
        ])
    return out
