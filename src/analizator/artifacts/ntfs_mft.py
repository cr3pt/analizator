# FILE: src/analizator/artifacts/ntfs_mft.py
"""$MFT parser and detector `mft` (T-052b): deleted records, timestomping, volume summary.

One streaming pass over /$MFT keeps only (parent, name) per record in compact arrays, so the
paths of deleted files can be rebuilt afterwards. Timestomping heuristics (low confidence alone):
- SI created earlier than FN created (tools like SetFileTime rewrite only $STANDARD_INFORMATION);
- all four SI times with zero sub-second part while the FN times have one (second-precision tools).
"""
from array import array
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any

from analizator.artifacts.ntfs_record import NtfsError, Record, parse_record, record_size, ref_split
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "windows.mft"
CHUNK = 1 << 20
MAX_RECORDS = 8_000_000
MAX_FINDINGS = 200_000
ROOT = 5
FIRST_USER = 24  # records 0-23 are metadata files or reserved
NS = 1_000_000_000
Reader = Callable[[int, int], bytes]


def iter_records(read: Reader, size: int, errors: list[str], start: int = 0,
                 limit: int = MAX_RECORDS) -> Iterator[tuple[int, Record | None]]:
    """(index, record) from `start`; None for an empty (never used) slot; bad records go to errors."""
    head = read(0, 64)
    rs = record_size(head)
    empty = bytes(rs)
    total = min(size // rs, limit)
    idx = start
    while idx < total:
        data = read(idx * rs, min(CHUNK, (total - idx) * rs))
        if len(data) < rs:
            break
        for k in range(len(data) // rs):
            raw = data[k * rs:(k + 1) * rs]
            if raw[:4] != b"FILE":
                if raw != empty and raw[:4] != b"BAAD":
                    errors.append(f"$MFT record {idx + k}: no FILE signature")
                yield idx + k, None
                continue
            try:
                yield idx + k, parse_record(raw, idx + k)
            except NtfsError as exc:
                errors.append(f"$MFT record {idx + k}: {exc}")
                yield idx + k, None
        idx += len(data) // rs
    if size // rs > limit:
        errors.append(f"$MFT: only the first {limit} records read")


@dataclass(slots=True)
class Paths:
    """Record number -> (parent, name) for path reconstruction, ~70 bytes per record."""

    parents: array[int]
    seqs: array[int]
    names: list[str | None]

    @classmethod
    def sized(cls, n: int) -> Paths:
        return cls(array("q", [-1]) * n, array("H", [0]) * n, [None] * n)

    def add(self, rec: Record) -> None:
        fn = rec.best_name()
        if fn is None or rec.base or rec.number >= len(self.names):
            return
        parent, _ = ref_split(fn.parent)
        self.parents[rec.number], self.seqs[rec.number], self.names[rec.number] = parent, rec.sequence, fn.name

    def path(self, num: int, depth: int = 256) -> str:
        parts: list[str] = []
        while num != ROOT and depth > 0:
            if not 0 <= num < len(self.names) or self.names[num] is None:
                return "/$OrphanFiles/" + "/".join(reversed(parts))
            parts.append(self.names[num] or "")
            num = self.parents[num]
            depth -= 1
        return "/" + "/".join(reversed(parts))


def _frac(t: int | None) -> int:
    return 0 if t is None else t % NS


def timestomp(rec: Record) -> list[str]:
    """Reasons this record's $STANDARD_INFORMATION times look rewritten (empty = none)."""
    fn = rec.best_name()
    if rec.si is None or fn is None:
        return []
    out = []
    sb, fb = rec.si.get("b"), fn.times.get("b")
    if sb is not None and fb is not None and sb + NS < fb:
        out.append("si_created_before_fn_created")
    si = [t for t in rec.si.values() if t is not None]
    if si and all(_frac(t) == 0 for t in si) and any(_frac(t) for t in fn.times.values()):
        out.append("si_whole_seconds")
    return out


def _times(prefix: str, t: dict[str, int | None] | None) -> dict[str, Any]:
    return {f"{prefix}_{k}_ns": v for k, v in (t or {}).items()}


def _data(rec: Record) -> dict[str, Any]:
    fn = rec.best_name()
    main = next((s for s in rec.streams if not s.name), None)
    return {"record": rec.number, "sequence": rec.sequence, "is_dir": rec.is_dir, "in_use": rec.in_use,
            "size": main.size if main else (fn.real_size if fn else 0),
            "resident_data": bool(main and main.resident and main.size),
            "streams": [s.name for s in rec.streams if s.name][:16], **_times("si", rec.si),
            **_times("fn", fn.times if fn else None)}


def _boot_info(fs: FileSystem, data: dict[str, Any], errors: list[str]) -> None:
    """$Boot (serial, geometry), $UpCase:$Info (Windows version, 8+), $Bitmap (cluster use)."""
    from analizator.artifacts.ntfs_meta import bitmap_stats, parse_boot, parse_upcase_info

    clusters = None
    for path in ("/$Boot", "/$UpCase:$Info", "/$Bitmap"):
        try:
            st = fs.stat(path)
        except (OSError, LookupError, ValueError):
            continue  # $UpCase:$Info exists only on volumes formatted by Windows 8+
        try:
            if path == "/$Boot":
                b = parse_boot(fs.read(path, 0, 512))
                clusters = b.total_sectors // b.sectors_per_cluster
                data.update(serial=b.serial_str(), serial64=f"{b.serial:016X}", cluster_size=b.cluster_size,
                            volume_bytes=b.total_sectors * b.bytes_per_sector, mft_cluster=b.mft_lcn)
            elif path == "/$UpCase:$Info":
                data["upcase_info"] = parse_upcase_info(fs.read(path, 0, 32))
            else:
                data["clusters"] = bitmap_stats(lambda o, n: fs.read("/$Bitmap", o, n), st.size, clusters)
        except (OSError, ValueError) as exc:
            errors.append(f"{path}: {exc}")


def _volume(fs: FileSystem, rec3: Record | None, mft_head: bytes, errors: list[str]) -> Artifact:
    data: dict[str, Any] = {"severity": "info"}
    if rec3 is not None:
        data.update(volume_name=rec3.volume_name, ntfs_version=rec3.volume_version,
                    dirty=bool((rec3.volume_flags or 0) & 1), volume_flags=rec3.volume_flags)
    _boot_info(fs, data, errors)
    try:
        mirr = fs.stat("/$MFTMirr")
        m = fs.read("/$MFTMirr", 0, min(mirr.size, len(mft_head)))
        data["mftmirr_matches"] = bool(m) and m == mft_head[:len(m)]
        if not data["mftmirr_matches"]:
            data["severity"] = "low"
    except (OSError, LookupError, ValueError) as exc:
        errors.append(f"$MFTMirr: {exc}")
    return Artifact(MODULE, "ntfs_volume", "/$Volume", None, data)


_CACHE: list[tuple[Any, Paths]] = []  # (filesystem object, its paths); identity, not id(), so no reuse


def mft_paths(fs: FileSystem, errors: list[str]) -> Paths | None:
    """Paths of the volume's $MFT, built once per filesystem object (shared by usnjrnl, recyclebin)."""
    if _CACHE and _CACHE[0][0] is fs:
        return _CACHE[0][1]
    try:
        st = fs.stat("/$MFT")
    except (OSError, LookupError, ValueError):
        return None
    rs = record_size(fs.read("/$MFT", 0, 64))
    paths = Paths.sized(min(st.size // rs, MAX_RECORDS))
    for _, rec in iter_records(lambda o, n: fs.read("/$MFT", o, n), st.size, []):
        if rec is not None:
            paths.add(rec)
    _remember(fs, paths)
    return paths


def _remember(fs: FileSystem, paths: Paths) -> None:
    _CACHE[:] = [(fs, paths)]  # one volume at a time: the worker scans one filesystem per task


def scan_mft(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    try:
        st = fs.stat("/$MFT")
    except (OSError, LookupError, ValueError):
        return
    if st.kind != "file" or st.size < 1024:
        return
    rs = record_size(fs.read("/$MFT", 0, 64))
    paths = Paths.sized(min(st.size // rs, MAX_RECORDS))
    deleted: list[Record] = []
    stomped: list[tuple[Record, list[str]]] = []
    rec3 = None
    for idx, rec in iter_records(lambda o, n: fs.read("/$MFT", o, n), st.size, errors):
        if rec is None:
            continue
        paths.add(rec)
        if idx == 3:
            rec3 = rec
        if idx < FIRST_USER or rec.base:
            continue
        if not rec.in_use and rec.names and len(deleted) < MAX_FINDINGS:
            deleted.append(rec)
        elif rec.in_use and len(stomped) < MAX_FINDINGS and (why := timestomp(rec)):
            stomped.append((rec, why))
    _remember(fs, paths)
    yield _volume(fs, rec3, fs.read("/$MFT", 0, 4 * rs), errors)
    for rec in deleted:
        fn = rec.best_name()
        parent = paths.path(ref_split(fn.parent)[0]) if fn else "/$OrphanFiles"
        path = parent.rstrip("/") + "/" + (fn.name if fn else f"record-{rec.number}")
        yield Artifact(MODULE, "mft_deleted", path, (rec.si or {}).get("c"), {"severity": "info", **_data(rec)})
    for rec, why in stomped:
        sev = "medium" if "si_created_before_fn_created" in why else "low"
        yield Artifact(MODULE, "mft_timestomp", paths.path(rec.number), (rec.si or {}).get("b"),
                       {"severity": sev, "reasons": why, **_data(rec)}, ("T1070.006",))
