"""Read-only inventory of registered evidence and recorded acquisition outcomes."""
import re
import sqlite3
import stat
from collections import Counter, defaultdict
from contextlib import closing
from pathlib import Path
from typing import Any

from analizator.audit import verify
from analizator.contracts.types import AuditEvent
from analizator.hashing import LOGICAL_MEDIA, MEMORY_FILE, PHYSICAL_SEGMENTS

_OUTCOMES = {
    "acquire_done": ("verified_at_acquisition", True),
    "acquire_unverified": ("unverified", None),
    "acquire_mismatch": ("mismatch", False),
}


def _key(row: dict[str, Any]) -> tuple:
    return row["path"], row["format"], row["size"], row["sha256"]


def path_availability(path: str) -> str:
    """Check only the recorded location, not the identity or completeness of its contents."""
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
    observed_scopes: dict[tuple[str, int, str], set[tuple[str | None, str]]] = defaultdict(set)

    def collect(line: int, event: AuditEvent) -> None:
        d = event.details
        if not isinstance(d, dict) or not isinstance(event.target, str) or not event.target:
            return
        fmt, size = d.get("format"), d.get("size")
        if (type(size) is not int or size < 0 or not isinstance(event.sha256, str)
                or not re.fullmatch(r"[a-f0-9]{64}", event.sha256)):
            return
        outcome = _OUTCOMES.get(event.action) if isinstance(event.action, str) else None
        if outcome is not None or event.action in ("convert_done", "convert_mismatch"):
            scope = LOGICAL_MEDIA
        elif event.action in ("ad1_added", "ad1_duplicate"):
            fmt, scope = "ad1", PHYSICAL_SEGMENTS
        elif event.action in ("hash_done", "hash_mismatch"):
            scope = MEMORY_FILE if fmt == "memory" else LOGICAL_MEDIA
        else:
            return
        observed_scopes[event.target, size, event.sha256].add((fmt if isinstance(fmt, str) else None, scope))

        if outcome is None or not isinstance(fmt, str) or d.get("verified", ...) is not outcome[1]:
            return
        bad = d.get("bad_sectors")
        acquisitions.append({"evidence_id": None, "path": event.target, "format": fmt, "size": size,
                             "sha256": event.sha256, "verification": outcome[0], "audit_line": line,
                             "bad_sectors": bad if type(bad) is int and bad >= 0 else None})

    audit = verify(str(case / "audit.jsonl"), on_event=collect)
    if not audit.ok:
        acquisitions.clear()
        observed_scopes.clear()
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
        path, fmt, size, sha = row["path"], row["format"], row["size"], row["sha256"]
        scopes = {scope for recorded_format, scope in observed_scopes.get((path, size, sha), ())
                  if recorded_format == fmt or recorded_format is None and fmt not in ("memory", "ad1")}
        row["digest_scope"] = (next(iter(scopes)) if len(scopes) == 1 else "unknown") if sha else None
        row["availability"] = path_availability(path) if check_paths and isinstance(path, str) else "not_checked"
    return {"audit": {"ok": audit.ok, "entries": audit.entries, "error": audit.error},
            "content_rechecked": False, "evidence": rows}
