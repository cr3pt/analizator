"""Read-only inventory of registered evidence and recorded acquisition outcomes."""
import re
import sqlite3
import stat
from collections import Counter
from contextlib import closing
from pathlib import Path
from typing import Any

from analizator.audit import verify
from analizator.contracts.types import AuditEvent

_OUTCOMES = {
    "acquire_done": ("verified_at_acquisition", True),
    "acquire_unverified": ("unverified", None),
    "acquire_mismatch": ("mismatch", False),
}


def _key(row: dict[str, Any]) -> tuple:
    return row["path"], row["format"], row["size"], row["sha256"]


def _availability(path: str) -> str:
    location = Path(path)
    if not location.is_absolute() or path.startswith(("//", "\\\\")):
        return "not_checked"
    try:
        info = location.lstat()
    except (OSError, ValueError):
        return "unavailable"
    if getattr(info, "st_file_attributes", 0) & 0x400:
        return "not_checked"  # Windows reparse point
    if not (stat.S_ISREG(info.st_mode) or stat.S_ISDIR(info.st_mode)):
        return "not_checked"
    return "path_present"


def inventory(case: Path, *, check_paths: bool = False) -> dict[str, Any]:
    """Never migrate the case DB, rehash samples, or append to/recover the audit."""
    db = case / "case.db"
    try:
        with closing(sqlite3.connect(db.absolute().as_uri() + "?mode=ro", uri=True)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA trusted_schema = OFF")
            rows = [dict(row) for row in conn.execute(
                "SELECT id AS evidence_id, path, format, size, sha256 FROM evidence ORDER BY id"
            )]
    except sqlite3.Error as exc:
        raise ValueError(f"cannot read an existing case database: {exc}") from exc

    acquisitions: list[dict[str, Any]] = []

    def collect(line: int, event: AuditEvent) -> None:
        outcome = _OUTCOMES.get(event.action) if isinstance(event.action, str) else None
        d = event.details
        if outcome is None or not isinstance(d, dict) or d.get("verified", ...) is not outcome[1]:
            return
        fmt, size = d.get("format"), d.get("size")
        if (not isinstance(event.target, str) or not event.target or not isinstance(fmt, str)
                or type(size) is not int or size < 0 or not isinstance(event.sha256, str)
                or not re.fullmatch(r"[a-f0-9]{64}", event.sha256)):
            return
        bad = d.get("bad_sectors")
        acquisitions.append({"evidence_id": None, "path": event.target, "format": fmt, "size": size,
                             "sha256": event.sha256, "verification": outcome[0], "audit_line": line,
                             "bad_sectors": bad if type(bad) is int and bad >= 0 else None})

    audit = verify(str(case / "audit.jsonl"), on_event=collect)
    if not audit.ok:
        acquisitions.clear()
    verified = {_key(row): row for row in acquisitions if row["verification"] == "verified_at_acquisition"}
    counts = Counter(_key(row) for row in rows)
    linked_lines = set()
    for row in rows:
        key = _key(row)
        found = verified.get(key) if counts[key] == 1 else None
        row.update(verification="not_verified", audit_line=None, bad_sectors=None)
        if found is not None:
            row.update({name: found[name] for name in ("verification", "audit_line", "bad_sectors")})
            linked_lines.add(found["audit_line"])
    rows.extend(row for row in acquisitions if row["audit_line"] not in linked_lines)
    for row in rows:
        path = row["path"]
        row["availability"] = _availability(path) if check_paths and isinstance(path, str) else "not_checked"
    return {"audit": {"ok": audit.ok, "entries": audit.entries, "error": audit.error},
            "content_rechecked": False, "evidence": rows}
