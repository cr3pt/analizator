"""Qt-free GUI logic: image session, directory rows, previews, case artifacts.

Evidence is only read (SPEC 4.1). Every string derived from evidence that reaches a widget passes
through printable() so hostile names cannot inject control sequences.
"""
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator import commands_fs
from analizator.commands_fs import _check_tz, printable, select_partition
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import InProcessFs, WorkerFs
from analizator.isolated import open_evidence
from analizator.isolated import partition_table as scan_partitions
from analizator.timeutil import to_iso

MAX_PREVIEW = 1 << 20
HEX_PAGE = 4096
_SEVERITY_ORDER = {"high": 0, "medium": 1, "info": 2}


@dataclass(frozen=True, slots=True)
class Row:
    name: str
    path: str
    kind: str
    size: int
    mtime: str
    flags: str
    inode: int

    @property
    def is_dir(self) -> bool:
        return self.kind == "dir"


def human_size(n: int) -> str:
    size = float(n)
    for unit in ("B", "KiB", "MiB", "GiB"):
        if size < 1024 or unit == "GiB":
            return f"{int(size)} B" if unit == "B" else f"{size:.1f} {unit}"
        size /= 1024
    return str(n)


def row_from_entry(e: FileEntry, tz: str | None = None) -> Row:
    flags = [f for f, on in (("deleted", not e.allocated), ("symlink", e.kind == "symlink")) if on]
    mtime = "" if e.mtime_ns is None else to_iso(e.mtime_ns, tz)
    return Row(printable(e.path.rsplit("/", 1)[-1]), e.path, e.kind, e.size, mtime, ", ".join(flags), e.inode)


def hexdump(data: bytes, base: int = 0, width: int = 16) -> str:
    lines = []
    for i in range(0, len(data), width):
        chunk = data[i : i + width]
        hexpart = " ".join(f"{b:02x}" for b in chunk)
        text = "".join(chr(b) if 32 <= b < 127 else "." for b in chunk)
        lines.append(f"{base + i:08x}  {hexpart:<{width * 3 - 1}}  |{text}|")
    return "\n".join(lines)


def as_text(data: bytes) -> str | None:
    """Printable text view, or None when the data looks binary."""
    if b"\x00" in data[:4096]:
        return None
    text = data.decode("utf-8", errors="replace")
    return "".join(c if c in "\n\t" or c.isprintable() else f"\\u{ord(c):04x}" for c in text)


def format_meta(meta: dict[str, str]) -> str:
    return "\n".join(f"{k}: {v}" for k, v in meta.items())


class Session:
    def __init__(self, image: str, tz: str | None = None) -> None:
        _check_tz(tz)
        self.tz = tz
        self.img = open_evidence(image)
        try:
            self.partitions: tuple[Partition, ...] = tuple(scan_partitions(self.img).partitions)
        except Exception:
            self.img.close()
            raise
        self.fs: Any = None
        self.fs_type = ""

    def open_partition(self, index: int | None, volume: int = 0) -> str:
        """Parsing runs in the sandboxed worker (T-012f2); one short worker per request."""
        part = select_partition(self.img, index)
        if commands_fs.USE_WORKER:
            fs: Any = WorkerFs(self.img, part, volume=volume)
            fs.walk("/", False, lambda e: None)  # opens the filesystem once to fail early
        else:
            fs = InProcessFs(commands_fs.FS_FACTORY(commands_fs._in_process(self.img), part))
        self.fs = fs
        self.fs_type = str(fs.fs_type)
        return self.fs_type

    def _need_fs(self) -> Any:
        if self.fs is None:
            raise ValueError("no partition opened")
        return self.fs

    def children(self, path: str = "/") -> list[Row]:
        entries: list[FileEntry] = []
        self._need_fs().walk(path, False, entries.append)
        rows = [row_from_entry(e, self.tz) for e in entries]
        rows.sort(key=lambda r: (not r.is_dir, r.name.lower()))
        return rows

    def preview(self, path: str, offset: int = 0, size: int = HEX_PAGE) -> bytes:
        return self._need_fs().read(path, max(0, offset), max(0, min(size, MAX_PREVIEW)))

    def metadata(self, path: str) -> dict[str, str]:
        e, xattrs = self._need_fs().stat(path)

        def t(ns: int | None) -> str:
            return "" if ns is None else to_iso(ns, self.tz)

        meta = {"path": printable(e.path), "kind": e.kind, "size": str(e.size), "inode": str(e.inode),
                "allocated": str(e.allocated), "modified": t(e.mtime_ns), "accessed": t(e.atime_ns),
                "changed": t(e.ctime_ns), "created": t(e.btime_ns)}
        for name, size in xattrs.items():
            meta[f"xattr {printable(name)}"] = f"{size} bytes"
        return meta

    def close(self) -> None:
        self.img.close()


def load_artifacts(case_dir: str, tz: str | None = None) -> list[dict[str, str]]:
    """Artifacts of a case, most severe first. The database is opened read-only (never created)."""
    db = Path(case_dir) / "case.db"
    if not db.is_file():
        raise ValueError(f"no case database in {case_dir}")
    try:
        con = sqlite3.connect(db.resolve().as_uri() + "?mode=ro", uri=True)
        try:
            rows = con.execute(
                "SELECT module, kind, source_path, timestamp_ns, data, attack FROM artifacts").fetchall()
        finally:
            con.close()
    except sqlite3.Error as exc:
        raise ValueError(f"cannot read case database: {exc}") from exc
    out = []
    for module, kind, path, ts, data, attack in rows:
        try:
            parsed = json.loads(data)
            techniques = json.loads(attack)
        except ValueError:
            parsed, techniques = {}, []
        sev = str(parsed.get("severity", "-")) if isinstance(parsed, dict) else "-"
        out.append({"severity": sev, "module": printable(str(module)), "kind": printable(str(kind)),
                    "path": printable(str(path)), "time": "" if ts is None else to_iso(ts, tz),
                    "attack": ", ".join(printable(str(x)) for x in techniques)})
    out.sort(key=lambda r: (_SEVERITY_ORDER.get(r["severity"], 3), r["time"]))
    return out
