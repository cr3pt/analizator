# FILE: src/analizator/gui/casedata.py
"""Qt-free read-only view of a case directory for the GUI (T-040a).

The database is opened with mode=ro, so the GUI never creates or changes a case by reading it; all
changes go through CLI jobs (gui/jobs.py). Strings from evidence pass through printable().
"""
import json
import sqlite3
from collections.abc import Iterable
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo

from analizator.audit import VerifyResult, verify
from analizator.commands_fs import _check_tz, printable
from analizator.timeutil import to_iso

SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}


@dataclass(frozen=True, slots=True)
class Evidence:
    id: int
    path: str
    format: str
    size: int
    sha256: str

    @property
    def label(self) -> str:
        return f"#{self.id} {Path(self.path).name} ({self.format})"


class CaseView:
    def __init__(self, directory: str) -> None:
        self.dir = Path(directory)
        self.db_path = self.dir / "case.db"
        if not self.db_path.is_file():
            raise ValueError(f"no case database in {directory}")

    @property
    def name(self) -> str:
        return self.dir.name

    def _query(self, sql: str, args: Iterable[Any] = ()) -> list[sqlite3.Row]:
        try:
            con = sqlite3.connect(self.db_path.resolve().as_uri() + "?mode=ro", uri=True)
            con.row_factory = sqlite3.Row
            try:
                return con.execute(sql, tuple(args)).fetchall()
            finally:
                con.close()
        except sqlite3.Error as exc:
            raise ValueError(f"cannot read case database: {exc}") from exc

    def evidence(self) -> list[Evidence]:
        rows = self._query("SELECT id, path, format, size, sha256 FROM evidence ORDER BY id")
        return [Evidence(r["id"], r["path"], r["format"], r["size"], r["sha256"] or "") for r in rows]

    def artifacts(self, tz: str | None = None) -> list[dict[str, Any]]:
        """Rows for the artifact table, most severe first; "id" is the target for notes and tags."""
        _check_tz(tz)
        tags = self.tags_by_target()
        out = []
        for r in self._query("SELECT * FROM artifacts"):
            data = _loads(r["data"], {})
            attack = _loads(r["attack"], [])
            sev = str(data.get("severity", "-")) if isinstance(data, dict) else "-"
            out.append({
                "id": int(r["id"]), "severity": printable(sev), "module": printable(str(r["module"])),
                "kind": printable(str(r["kind"])), "path": printable(str(r["source_path"])),
                "ts_ns": r["timestamp_ns"],
                "time": "" if r["timestamp_ns"] is None else to_iso(r["timestamp_ns"], tz),
                "attack": ", ".join(printable(str(x)) for x in attack) if isinstance(attack, list) else "",
                "tags": ", ".join(tags.get(("artifact", str(r["id"])), [])),
                "detail": printable(json.dumps(data, ensure_ascii=False, sort_keys=True)),
            })
        out.sort(key=lambda row: (SEVERITY_ORDER.get(row["severity"], 3), row["time"], row["id"]))
        return out

    def tags_by_target(self) -> dict[tuple[str, str], list[str]]:
        rows = self._query("SELECT t.name, l.target_type, l.target FROM tags t "
                           "JOIN tag_links l ON l.tag_id = t.id ORDER BY t.name")
        out: dict[tuple[str, str], list[str]] = {}
        for r in rows:
            out.setdefault((r["target_type"], r["target"]), []).append(printable(r["name"]))
        return out

    def annotations(self, tz: str | None = None) -> list[dict[str, str]]:
        """Notes, tags and bookmarks as one list of rows (type, target, text, author, time)."""
        rows = [{"type": "note", "target": f"{r['target_type']}:{r['target']}", "text": r["body"],
                 "author": r["author"], "time": to_iso(r["created_ns"], tz)}
                for r in self._query("SELECT * FROM notes ORDER BY id")]
        rows += [{"type": "tag", "target": f"{t}:{v}", "text": name, "author": "", "time": ""}
                 for (t, v), names in self.tags_by_target().items() for name in names]
        rows += [{"type": "bookmark", "target": f"file:{r['evidence_id']}:{r['path']}", "text": r["comment"],
                  "author": "", "time": to_iso(r["created_ns"], tz)}
                 for r in self._query("SELECT * FROM bookmarks ORDER BY id")]
        return [{k: printable(str(v)) for k, v in row.items()} for row in rows]

    def verify(self) -> VerifyResult:
        return verify(str(self.dir / "audit.jsonl"))

    def exports_dir(self) -> Path:
        return self.dir / "exports"


def _loads(text: str, default: Any) -> Any:
    try:
        return json.loads(text)
    except (ValueError, TypeError):
        return default


def load_timeline(path: str, tz: str | None = None) -> list[dict[str, Any]]:
    """Rows of a `timeline --format json` file, times rendered in tz from ts_ns."""
    _check_tz(tz)
    with open(path, encoding="utf-8") as fh:
        raw = json.load(fh)
    if not isinstance(raw, list):
        raise ValueError("timeline file is not a JSON list")
    out = []
    for ev in raw:
        ts = ev.get("ts_ns") if isinstance(ev, dict) else None
        if not isinstance(ts, int) or isinstance(ts, bool):
            continue
        out.append({"ts_ns": ts, "time": to_iso(ts, tz), "macb": printable(str(ev.get("macb", ""))),
                    "source": printable(str(ev.get("source", ""))), "kind": printable(str(ev.get("kind", ""))),
                    "path": printable(str(ev.get("path", ""))), "detail": printable(str(ev.get("detail", "")))})
    return out


def matches(row: dict[str, Any], text: str, columns: Iterable[str]) -> bool:
    """Case-insensitive substring filter over the given columns; empty text matches everything."""
    needle = text.strip().lower()
    return not needle or any(needle in str(row.get(c, "")).lower() for c in columns)


def parse_bound(text: str, tz: str | None = None, end: bool = False) -> int | None:
    """"YYYY-MM-DD[ HH:MM[:SS]]" in tz (default UTC) -> ns; a bare date as `end` covers the whole day."""
    text = text.strip().replace("T", " ")
    if not text:
        return None
    zone = ZoneInfo(tz) if tz else UTC
    for fmt in ("%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M", "%Y-%m-%d"):
        try:
            dt = datetime.strptime(text, fmt).replace(tzinfo=zone)
        except ValueError:
            continue
        ns = int(dt.timestamp()) * 1_000_000_000
        if end:
            ns += (86_400 if fmt == "%Y-%m-%d" else 60 if fmt == "%Y-%m-%d %H:%M" else 1) * 1_000_000_000 - 1
        return ns
    raise ValueError(f"bad date {text!r}: use YYYY-MM-DD or YYYY-MM-DD HH:MM[:SS]")


def in_range(row: dict[str, Any], start: int | None, stop: int | None) -> bool:
    ts = row.get("ts_ns")
    if start is None and stop is None:
        return True
    return isinstance(ts, int) and (start is None or ts >= start) and (stop is None or ts <= stop)
