# FILE: src/analizator/plugins/standard/ntfs_usn.py
"""USN change journal $Extend/$UsnJrnl:$J (T-052c): USN_RECORD_V2/V3 and detector `usnjrnl`.

The $J stream is sparse: its head is usually gigabytes of zeros, skipped per chunk. Records are
8-byte aligned; V4 (range tracking) records carry no name and are only stepped over.
Source: Microsoft docs, USN_RECORD_V2 / USN_RECORD_V3 structures and USN_REASON_* constants.
"""
import re
import struct
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from analizator.artifacts.ntfs_record import attr_flags, ft, ref_split
from analizator.contracts.types import Artifact, FileEntry
from analizator.native_core import kernel

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

_usn = kernel("usn")
MODULE = "windows.usnjrnl"
PATH = "/$Extend/$UsnJrnl:$J"
MAX_PATH = "/$Extend/$UsnJrnl:$Max"
CHUNK = 4 << 20
MAX_RECORD = 64 * 1024
REASONS = ((0x1, "data_overwrite"), (0x2, "data_extend"), (0x4, "data_truncation"),
           (0x10, "named_data_overwrite"), (0x20, "named_data_extend"), (0x40, "named_data_truncation"),
           (0x100, "file_create"), (0x200, "file_delete"), (0x400, "ea_change"), (0x800, "security_change"),
           (0x1000, "rename_old_name"), (0x2000, "rename_new_name"), (0x4000, "indexable_change"),
           (0x8000, "basic_info_change"), (0x10000, "hard_link_change"), (0x20000, "compression_change"),
           (0x40000, "encryption_change"), (0x80000, "object_id_change"), (0x100000, "reparse_point_change"),
           (0x200000, "stream_change"), (0x400000, "transacted_change"), (0x800000, "integrity_change"),
           (0x80000000, "close"))
_NONZERO = re.compile(rb"[^\x00]")
_ZERO_PAGE = bytes(4096)
Reader = Callable[[int, int], bytes]


@dataclass(frozen=True, slots=True)
class UsnRecord:
    offset: int
    version: int
    usn: int
    timestamp_ns: int | None
    reason: int
    name: str
    file_ref: int
    parent_ref: int
    attributes: int
    source_info: int

    def reasons(self) -> list[str]:
        return [n for bit, n in REASONS if self.reason & bit]


def parse_usn(buf: bytes, off: int, base: int = 0) -> tuple[UsnRecord | None, int]:
    """(record or None, its length) at buf[off]; length 0 = not a record (zeros or garbage)."""
    if off + 8 > len(buf):
        return None, 0
    if _usn and type(buf) is bytes and off >= 0:
        item = _usn(buf, off)
        if item is not None:
            length, major, usn, ts, reason, name, fref, pref, attrs, src = item
            return UsnRecord(base + off, major, usn, ft(ts) if ts > 0 else None,
                             reason, name, fref, pref, attrs, src), length
    length, major = struct.unpack_from("<IH", buf, off)
    if length < 8 or length % 8 or length > MAX_RECORD or major not in (2, 3, 4):
        return None, 0
    if off + length > len(buf):
        return None, length  # cut by the read window: the caller reads again from here
    if major == 4:
        return None, length
    if major == 2 and length >= 60:
        fref, pref, usn, ts, reason, src, _sec, attrs, nlen, nofs = struct.unpack_from("<QQqqIIIIHH", buf, off + 8)
    elif major == 3 and length >= 76:
        flo, fhi, plo, phi, usn, ts, reason, src, _sec, attrs, nlen, nofs = struct.unpack_from(
            "<QQQQqqIIIIHH", buf, off + 8)
        fref, pref = flo | (fhi << 64), plo | (phi << 64)
    else:
        return None, 0
    if nofs + nlen > length:
        return None, 0
    name = bytes(buf[off + nofs:off + nofs + nlen]).decode("utf-16-le", "replace")
    return UsnRecord(base + off, major, usn, ft(ts) if ts > 0 else None, reason, name, fref, pref, attrs, src), length


def parse_max(b: bytes) -> dict[str, int | None]:
    """$UsnJrnl:$Max: size limits, journal id (= FILETIME of the journal's creation) and lowest valid USN."""
    if len(b) < 32:
        raise ValueError("short $UsnJrnl:$Max")
    size, delta, jid, low = struct.unpack_from("<QQQq", b, 0)
    return {"maximum_size": size, "allocation_delta": delta, "journal_id": jid,
            "created_ns": ft(jid) if 0 < jid < 1 << 62 else None, "lowest_valid_usn": low}


def first_data(read: Reader, size: int, window: int = 64 * 1024) -> int:
    """Start of the allocated tail of $J: the head released by the journal reads as zeros.

    Binary search on window-sized probes; assumes zeros only before the data, which is how NTFS
    trims the journal (it deallocates from the start).
    """
    lo, hi = 0, max(0, size - 1) // window
    if not read(hi * window, window).strip(b"\0"):
        return 0  # unusual layout: let the caller scan everything
    while lo < hi:
        mid = (lo + hi) // 2
        if read(mid * window, window).strip(b"\0"):
            hi = mid
        else:
            lo = mid + 1
    return lo * window


def iter_usn(read: Reader, size: int, start: int = 0, limit: int | None = None,
             *, errors: list[str] | None = None) -> Iterator[UsnRecord]:
    pos, count = start, 0
    unsupported, first_unsupported = 0, None
    while pos < size and (limit is None or count < limit):
        data = read(pos, min(CHUNK, size - pos))
        if not data:
            if errors is not None:
                errors.append(f"$UsnJrnl:$J short read: bytes {pos}–{size - 1} could not be checked")
            break
        off = 0
        while off + 8 <= len(data):
            rec, n = parse_usn(data, off, pos)
            if n == 0:
                # Skip only complete zero pages. A header can straddle the next page.
                scan = off + 8
                while data.startswith(_ZERO_PAGE, scan):
                    scan += len(_ZERO_PAGE)
                m = _NONZERO.search(data, scan)
                off = len(data) if m is None else max(off + 8, m.start() - m.start() % 8)
                continue
            if off + n > len(data):
                break
            if rec is None and struct.unpack_from("<H", data, off + 4)[0] == 4:
                first_unsupported = pos + off if first_unsupported is None else first_unsupported
                unsupported += 1
            off += n
            if rec is not None:
                yield rec
                count += 1
                if limit is not None and count >= limit:
                    return
        if off == 0:
            if errors is not None and (len(data) < size - pos or data.strip(b"\0")):
                errors.append(f"$UsnJrnl:$J incomplete record or read at byte {pos}; "
                              f"bytes {pos}–{size - 1} could not be fully checked")
            break
        pos += off
    if errors is not None and unsupported:
        errors.append(f"$UsnJrnl:$J: {unsupported} version 4 record(s) not decoded; first at byte {first_unsupported}")


def file_number(ref: int) -> int:
    return ref_split(ref & ((1 << 64) - 1))[0]


def _journal(fs: FileSystem, j_size: int, errors: list[str]) -> Iterator[Artifact]:
    try:
        info = parse_max(fs.read(MAX_PATH, 0, 32))
        # a journal created recently on an old volume can mean `fsutil usn deletejournal` (T1070)
        yield Artifact(MODULE, "usn_journal", MAX_PATH, info["created_ns"],
                       {"severity": "info", **info, "j_size": j_size})
    except (OSError, LookupError, ValueError) as exc:
        errors.append(f"$UsnJrnl:$Max: {exc}")


def scan_usnjrnl(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    try:
        st = fs.stat(PATH)
    except (OSError, LookupError, ValueError):
        return
    if st.kind != "file" or not st.size:
        return
    from analizator.plugins.standard.ntfs_mft import mft_paths

    try:
        fs.stat(MAX_PATH)
    except (OSError, LookupError, ValueError):
        pass  # some tools export $J alone
    else:
        yield from _journal(fs, st.size, errors)
    paths = mft_paths(fs, errors)
    read = lambda o, k: fs.read(PATH, o, k)  # noqa: E731
    # Do not infer that the range before the first sampled nonzero window
    # contains no evidence; images need not have the usual sparse layout.
    for r in iter_usn(read, st.size, errors=errors):
        parent = paths.parent_path(r.parent_ref) if paths else "/$OrphanFiles"
        data = {"severity": "info", "usn": r.usn, "reasons": r.reasons(), "name": r.name, "version": r.version,
                "file_record": file_number(r.file_ref), "file_sequence": (r.file_ref >> 48) & 0xFFFF,
                "parent_record": file_number(r.parent_ref), "parent_sequence": (r.parent_ref >> 48) & 0xFFFF,
                "attributes": attr_flags(r.attributes),
                "source_info": r.source_info, "offset": r.offset}
        yield Artifact(MODULE, "usn_record", parent.rstrip("/") + "/" + r.name, r.timestamp_ns, data)
