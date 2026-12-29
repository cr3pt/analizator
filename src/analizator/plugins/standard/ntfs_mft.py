# FILE: src/analizator/plugins/standard/ntfs_mft.py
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
MAX_PATH_RECORDS = 8_000_000
FINDING_BUFFER = 4096
ROOT = 5
FIRST_USER = 24  # records 0-23 are metadata files or reserved
NS = 1_000_000_000
Reader = Callable[[int, int], bytes]


def iter_records(read: Reader, size: int, errors: list[str], start: int = 0,
                 limit: int | None = None) -> Iterator[tuple[int, Record | None]]:
    """(index, record) from `start`; None for an empty (never used) slot; bad records go to errors."""
    head = read(0, 64)
    rs = record_size(head)
    empty = bytes(rs)
    total = size // rs if limit is None else min(size // rs, limit)
    idx = start
    while idx < total:
        data = read(idx * rs, min(CHUNK, (total - idx) * rs))
        if len(data) < rs:
            errors.append(f"$MFT: short read at record {idx}; records {idx}–{total - 1} could not be checked")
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
    if limit is not None and size // rs > limit:
        errors.append(f"$MFT: parent path index excludes records {limit}–{size // rs - 1}")
    if size % rs:
        errors.append(f"$MFT: {size % rs} trailing bytes do not form a complete record")


@dataclass(slots=True)
class Paths:
    """Record number -> (parent, name) for path reconstruction, ~70 bytes per record."""

    parents: array[int]  # full reference, including the parent sequence
    seqs: array[int]
    names: list[str | None]
    directories: bytearray

    @classmethod
    def sized(cls, n: int) -> Paths:
        return cls(array("Q", [0]) * n, array("H", [0]) * n, [None] * n, bytearray(n))

    def add(self, rec: Record) -> None:
        fn = rec.best_name()
        if fn is None or rec.base or rec.number >= len(self.names):
            return
        self.parents[rec.number] = fn.parent
        self.seqs[rec.number] = rec.sequence
        self.names[rec.number] = fn.name
        self.directories[rec.number] = rec.is_dir

    def parent_path(self, ref: int) -> str:
        """Resolve only NTFS references that fit the MFT record/sequence format."""
        if not 0 <= ref < 1 << 64:
            return "/$OrphanFiles"
        num, seq = ref_split(ref)
        return self.path(num, parent_seq=seq)

    def path(self, num: int, depth: int = 256, *, parent_seq: int | None = None) -> str:
        parts: list[str] = []
        seen: set[int] = set()
        while True:
            if num == ROOT:
                # The root is implicit in partial MFTs. Reject a known conflicting reference.
                if num < len(self.names) and self.names[num] is not None:
                    if not self.directories[num] or (parent_seq and self.seqs[num] != parent_seq):
                        break
                return "/" + "/".join(reversed(parts))
            if depth <= 0 or num in seen or not 0 <= num < len(self.names) or self.names[num] is None:
                break
            if parent_seq is not None and not self.directories[num]:
                break
            if parent_seq and self.seqs[num] != parent_seq:
                break
            seen.add(num)
            parts.append(self.names[num] or "")
            num, parent_seq = ref_split(self.parents[num])
            depth -= 1
        return "/$OrphanFiles/" + "/".join(reversed(parts))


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
    parent, parent_seq = ref_split(fn.parent) if fn else (None, None)
    return {"parent_record": parent, "parent_sequence": parent_seq,
            "record": rec.number, "sequence": rec.sequence, "is_dir": rec.is_dir, "in_use": rec.in_use,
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
    paths = Paths.sized(min(st.size // rs, MAX_PATH_RECORDS))
    for _, rec in iter_records(lambda o, n: fs.read("/$MFT", o, n), st.size, errors, limit=MAX_PATH_RECORDS):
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
    paths = Paths.sized(min(st.size // rs, MAX_PATH_RECORDS))

    def read(o: int, n: int) -> bytes:
        return fs.read("/$MFT", o, n)

    def finding(idx: int, rec: Record | None) -> tuple[Record, list[str]] | None:
        if rec is None or idx < FIRST_USER or rec.base:
            return None
        if not rec.in_use and rec.names:
            return rec, []
        if rec.in_use and (why := timestomp(rec)):
            return rec, why
        return None

    # Usual case: one pass. If findings exceed this RAM buffer, rebuild them
    # in a streaming second pass after the path index is available.
    saved: list[tuple[Record, list[str]]] | None = []
    rec3 = None
    for idx, rec in iter_records(read, st.size, errors):
        if rec is not None and idx < MAX_PATH_RECORDS:
            paths.add(rec)
        if idx == 3:
            rec3 = rec
        if saved is not None and (item := finding(idx, rec)) is not None:
            if len(saved) == FINDING_BUFFER:
                saved = None
            else:
                saved.append(item)
    if st.size // rs > MAX_PATH_RECORDS:
        errors.append(f"$MFT: parent path index excludes records {MAX_PATH_RECORDS}–{st.size // rs - 1}; "
                      "record analysis was not restricted to the index")
    _remember(fs, paths)
    yield _volume(fs, rec3, read(0, 4 * rs), errors)
    candidates = (iter(saved) if saved is not None else
                  (item for i, rec in iter_records(read, st.size, errors) if (item := finding(i, rec)) is not None))
    for rec, why in candidates:
        if not rec.in_use:
            fn = rec.best_name()
            parent = paths.parent_path(fn.parent) if fn else "/$OrphanFiles"
            path = parent.rstrip("/") + "/" + (fn.name if fn else f"record-{rec.number}")
            yield Artifact(MODULE, "mft_deleted", path, (rec.si or {}).get("c"), {"severity": "info", **_data(rec)})
        else:
            sev = "medium" if "si_created_before_fn_created" in why else "low"
            yield Artifact(MODULE, "mft_timestomp", paths.path(rec.number), (rec.si or {}).get("b"),
                           {"severity": sev, "reasons": why, **_data(rec)}, ("T1070.006",))
