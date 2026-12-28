"""Qt-free GUI logic: image session, directory rows, previews, case artifacts.

Evidence is only read (SPEC 4.1). Every string derived from evidence that reaches a widget passes
through printable() so hostile names cannot inject control sequences.
"""
import json
import sqlite3
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from analizator import commands_fs
from analizator.case_index import Volume
from analizator.commands_fs import _check_tz, printable, resolve_partition
from analizator.contracts.types import FileEntry, Partition
from analizator.fsbackend import InProcessFs, WorkerFs
from analizator.gui.i18n import tr
from analizator.isolated import open_evidence
from analizator.isolated import partition_table as scan_partitions
from analizator.scan_scope import Scope
from analizator.timeutil import to_iso

MAX_PREVIEW = 1 << 20
MAX_FOUND = 200_000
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
    times: tuple[int | None, int | None, int | None, int | None] = (None, None, None, None)  # m, a, c, b ns

    def ns(self) -> dict[str, int | None]:
        """Raw times under the keys gui/datefilter.FILE_FIELDS uses."""
        return dict(zip(("mtime_ns", "atime_ns", "ctime_ns", "btime_ns"), self.times, strict=True))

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
    return Row(printable(e.path.rsplit("/", 1)[-1]), e.path, e.kind, e.size, mtime, ", ".join(flags), e.inode,
               (e.mtime_ns, e.atime_ns, e.ctime_ns, e.btime_ns))


def file_record(e: FileEntry, tz: str | None = None) -> dict[str, Any]:
    """A row of the date search result table (T-063b)."""
    def t(ns: int | None) -> str:
        return "" if ns is None else to_iso(ns, tz)

    row = row_from_entry(e, tz)
    return {"path": printable(e.path), "size": e.size, "created": t(e.btime_ns), "modified": t(e.mtime_ns),
            "accessed": t(e.atime_ns), "changed": t(e.ctime_ns), "flags": row.flags, "kind": e.kind,
            **row.ns()}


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
    _root: tuple[list[FileEntry], dict[str, str]] | None = None

    def __init__(self, image: str, tz: str | None = None, unlock: tuple[str, str] | None = None,
                 key_id: str | None = None) -> None:
        """unlock: ("password" | "recovery" | "bek", secret) for an encrypted DMG, APFS or BitLocker volume;
        kept in memory only. key_id: BitLocker protector Identifier to use."""
        self.key_id = key_id
        self.image_path = image
        _check_tz(tz)
        self.tz = tz
        self.unlock = unlock
        dmg_pw = unlock[1] if unlock and unlock[0] == "password" else None
        self.img = open_evidence(image, secret=dmg_pw)
        try:
            self.partitions: tuple[Partition, ...] = tuple(scan_partitions(self.img).partitions)
        except Exception:
            self.img.close()
            raise
        self.folder_kinds: dict[str, str] = {}
        self.catalog: Volume | None = None
        self.fs: Any = None
        self.fs_type = ""
        self.partition_index: int | None = None  # resolved index of the opened partition
        self._scan_scope: Scope | None = None

    def bitlocker_metadata(self, index: int | None) -> tuple[int, dict[str, Any]]:
        """Read only the selected partition's public metadata without passing a volume key."""
        part = resolve_partition(self.img, index, self.partitions)
        return part.index, WorkerFs(self.img, part).bitlocker_info()

    def bitlocker_ids(self, index: int | None) -> str:
        """Read only the selected partition's public metadata without passing a volume key."""
        from uuid import UUID

        _, meta = self.bitlocker_metadata(index)
        ids = []
        records = meta.get("protectors")
        if not isinstance(records, list):
            raise ValueError(tr("No BitLocker identifiers on this partition."))
        for record in records:
            if isinstance(record, dict) and isinstance(record.get("identifier"), str):
                guid = UUID(record["identifier"])
                ids.append(f"{record.get('type')} Identifier {{{guid}}}")
        if not ids:
            raise ValueError(tr("No BitLocker identifiers on this partition."))
        return "; ".join(ids)

    def open_partition(self, index: int | None, volume: int = 0, snapshot: Any = None,
                       *, prefetch_root: bool = False) -> str:
        """Parsing runs in the sandboxed worker (T-012f2); one short worker per request.
        snapshot: APFS snapshot name or ("vss", N) for a Volume Shadow Copy (T-066)."""
        self._root = None
        self._scan_scope = None
        self.folder_kinds = {}
        self.fs = None
        self.catalog = None
        self.partition_index = None
        self.fs_type = ""
        part = resolve_partition(self.img, index, self.partitions)
        shadow = snapshot[1] if isinstance(snapshot, tuple) else None
        snap = None if shadow is not None else snapshot
        if commands_fs.USE_WORKER:
            fs: Any = WorkerFs(self.img, part, volume=volume, unlock=self.unlock, snapshot=snap,
                                   key_id=self.key_id, shadow=shadow)
            if prefetch_root:
                # The browser needs this listing immediately. Avoid a second worker,
                # container initialization and volume unlock just to display it.
                entries: list[FileEntry] = []
                kinds = fs.browse("/", entries.append)
                self._root = entries, kinds
            else:
                platform = fs.probe_scan_layout()
                self._scan_scope = Scope(platform, str(fs.fs_type))
        else:
            fs = InProcessFs(commands_fs.FS_FACTORY(commands_fs._in_process(self.img), part))
            self._scan_scope = Scope(fs.probe_scan_layout(), str(fs.fs_type))
        self.catalog = None
        self.fs = fs
        self.fs_type = str(fs.fs_type)
        self.partition_index = part.index
        return self.fs_type

    def scan_scope(self) -> Scope:
        if self._scan_scope is None:
            fs = self._need_fs()
            platform = fs.probe_scan_layout()
            self._scan_scope = Scope(platform, self.fs_type)
        return self._scan_scope

    def snapshots(self, volume: int = 0) -> list[tuple[str, Any]]:
        """(label, name) of the APFS snapshots of volume in the opened partition (T-010d4), or
        (label, ("vss", N)) of the Volume Shadow Copies of an NTFS partition (T-066)."""
        fs = self._need_fs()
        if self.fs_type == "ntfs" and isinstance(fs, WorkerFs):
            return [(f"{tr('Shadow copy')} {s.get('index')} ({self._when(s.get('creation_ns'))})",
                     ("vss", int(s["index"]))) for s in fs.vss_stores() if type(s.get("index")) is int]
        if self.fs_type != "apfs" or not isinstance(fs, WorkerFs):
            return []
        out = []
        for v in fs.apfs_volumes():
            if v.get("index") != volume:
                continue
            for s in v.get("snapshots", []):
                ns = s.get("create_ns")
                when = to_iso(ns, self.tz) if type(ns) is int and ns > 0 else "?"
                out.append((f"{s.get('name')} ({when})", str(s.get("name"))))
        return out

    def _when(self, ns: Any) -> str:
        return to_iso(ns, self.tz) if type(ns) is int and ns > 0 else "?"

    def listing(self) -> Any:
        if self.catalog and self.catalog.ready():
            self.catalog.check(self.img)
            return self.catalog
        return self._need_fs()

    def _need_fs(self) -> Any:
        if self.fs is None:
            raise ValueError("no partition opened")
        return self.fs

    def children(self, path: str = "/") -> list[Row]:
        root, self._root = self._root, None
        source = self.listing()
        if path == "/" and source is self.fs and root is not None:
            entries, self.folder_kinds = root
        else:
            entries = []
            self.folder_kinds = source.browse(path, entries.append)
        rows = [row_from_entry(e, self.tz) for e in entries]
        rows.sort(key=lambda r: (not r.is_dir, r.name.lower()))
        return rows

    def find_path(self, text: str, limit: int = MAX_FOUND) -> tuple[list[dict[str, Any]], bool]:
        source = self.listing()
        if isinstance(source, Volume):
            entries = source.names(text, limit + 1)
            return [file_record(e, self.tz) for e in entries[:limit]], len(entries) > limit
        needle = text.casefold()
        return self.find(lambda row: needle in row["path"].casefold(), limit)

    def find(self, keep: Callable[[dict[str, Any]], bool], limit: int = MAX_FOUND) -> tuple[list[dict[str, Any]], bool]:
        """Every file of the volume whose record passes keep, from one recursive walk in the worker;
        (rows, truncated)."""
        found: list[dict[str, Any]] = []

        def sink(e: FileEntry) -> None:
            if len(found) <= limit and e.kind != "dir" and keep(rec := file_record(e, self.tz)):
                found.append(rec)

        self.listing().walk("/", True, sink)
        return found[:limit], len(found) > limit

    def reference(self) -> tuple[int | None, str]:
        """Default reference time for relative date bounds: image acquisition (T-063a)."""
        from analizator.gui.datefilter import image_reference

        acquired = getattr(self.img, "acquired", None)
        return image_reference(self.image_path, acquired() if callable(acquired) else "", self.tz)

    def preview(self, path: str, offset: int = 0, size: int = HEX_PAGE) -> bytes:
        return self._need_fs().read(path, max(0, offset), max(0, min(size, MAX_PREVIEW)))

    def safe_preview(self, path: str, plugin: str = "auto", page: int = 0, offset: int = 0, query: str = "") -> Any:
        """Checked preview blocks (preview.validate.Preview); decoded only in the worker (T-044)."""
        return self._need_fs().preview(path, plugin, page, offset, query)

    def metadata(self, path: str) -> dict[str, str]:
        e, xattrs = self._need_fs().stat(path)

        def t(ns: int | None) -> str:
            return "" if ns is None else to_iso(ns, self.tz)

        meta = {"path": printable(e.path), "kind": e.kind, "size": str(e.size), "inode": str(e.inode),
                "allocated": str(e.allocated), "modified": t(e.mtime_ns), "accessed": t(e.atime_ns),
                "changed": t(e.ctime_ns), "created": t(e.btime_ns)}
        if magic := getattr(self._need_fs(), "magic", ""):
            meta["magic bytes"] = printable(magic)
        for name, size in xattrs.items():
            meta[f"xattr {printable(name)}"] = f"{size} bytes"
        return meta

    def close(self) -> None:
        self._root = None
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


_PART_NAMES = {
    "7C3457EF-0000-11AA-AA11-00306543ECAC": "APFS", "48465300-0000-11AA-AA11-00306543ECAC": "HFS+",
    "426F6F74-0000-11AA-AA11-00306543ECAC": "Apple Boot", "C12A7328-F81F-11D2-BA4B-00A0C93EC93B": "EFI",
    "69646961-6700-11AA-AA11-00306543ECAC": "Apple iBoot System",
    "52637672-7900-11AA-AA11-00306543ECAC": "Apple Recovery",
    "EBD0A0A2-B9E5-4433-87C0-68B6B72699C7": "Microsoft data", "E3C9E316-0B5C-4DB8-817D-F92DF00215AE": "MS reserved",
    "DE94BBA4-06D1-4D40-A16A-BFD50179D6AC": "Windows recovery", "0FC63DAF-8483-4772-8E79-3D69D8477DE4": "Linux",
    "0657FD6D-A4AB-43C4-84E5-0933C84B4F4F": "Linux swap", "E6D6D379-F507-44C2-A23C-238F2A3DF928": "Linux LVM",
    "07": "NTFS/exFAT", "0B": "FAT32", "0C": "FAT32", "0E": "FAT16", "06": "FAT16", "83": "Linux",
    "82": "Linux swap", "8E": "Linux LVM", "AF": "HFS/HFS+", "EE": "GPT protective", "Apple_HFS": "HFS+",
    "Apple_APFS": "APFS",
}


def partition_label(p: Partition) -> str:
    """Combo box text: index, friendly type (raw id kept for unknown types), size, label."""
    kind = _PART_NAMES.get(p.type_id, p.type_id)
    return printable(f"{p.index}: {kind} {human_size(p.length)} {p.label or ''}".strip())
