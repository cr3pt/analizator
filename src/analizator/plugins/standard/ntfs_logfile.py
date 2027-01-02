# FILE: src/analizator/plugins/standard/ntfs_logfile.py
"""NTFS $LogFile (T-052d): restart area, RCRD pages, log record headers, file names; detector `logfile`.

Best effort: records are read page by page; a record that continues on the next page is skipped.
File names come from $FILE_NAME keys of index entries (Add/DeleteIndexEntry*) and from file records
written by InitializeFileRecordSegment. Log records have no own time: the timestamp is the name's
$FILE_NAME MFT-change time. Sources: libyal/libfsntfs "NTFS $LogFile" documentation, Microsoft
NTFS_LOG_RECORD_HEADER (ntfs.h in Windows Research Kernel), Carrier ch. 13.
"""
import struct
from collections import OrderedDict
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any

from analizator.artifacts.ntfs_record import FileName, NtfsError, _filename, apply_fixup, ref_split
from analizator.contracts.types import Artifact, FileEntry
from analizator.native_core import kernel

_ntfs_page = kernel("ntfs_page")


if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "windows.logfile"
PATH = "/$LogFile"
RECENT_LSNS = 65_536
OPS = ("Noop", "CompensationLogRecord", "InitializeFileRecordSegment", "DeallocateFileRecordSegment",
       "WriteEndOfFileRecordSegment", "CreateAttribute", "DeleteAttribute", "UpdateResidentValue",
       "UpdateNonresidentValue", "UpdateMappingPairs", "DeleteDirtyClusters", "SetNewAttributeSizes",
       "AddIndexEntryRoot", "DeleteIndexEntryRoot", "AddIndexEntryAllocation", "DeleteIndexEntryAllocation",
       "WriteEndOfIndexBuffer", "SetIndexEntryVcnRoot", "SetIndexEntryVcnAllocation", "UpdateFileNameRoot",
       "UpdateFileNameAllocation", "SetBitsInNonresidentBitMap", "ClearBitsInNonresidentBitMap", "HotFix",
       "EndTopLevelAction", "PrepareTransaction", "CommitTransaction", "ForgetTransaction",
       "OpenNonresidentAttribute", "OpenAttributeTableDump", "AttributeNamesDump", "DirtyPageTableDump",
       "TransactionTableDump", "UpdateRecordDataRoot", "UpdateRecordDataAllocation")
INDEX_ADD, INDEX_DEL, INIT_FRS = (0x0C, 0x0E), (0x0D, 0x0F), 0x02
Reader = Callable[[int, int], bytes]


def op_name(op: int) -> str:
    return OPS[op] if op < len(OPS) else f"op_{op:#x}"


@dataclass(slots=True)
class Restart:
    page_size: int
    log_page_size: int
    version: str
    current_lsn: int
    clean: bool
    file_size: int
    data_offset: int
    clients: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class LogRecord:
    lsn: int
    prev_lsn: int
    transaction: int
    redo: int
    undo: int
    target_attribute: int
    target_vcn: int
    names: tuple[tuple[str, FileName], ...] = ()  # (source "redo"/"undo", $FILE_NAME)


def parse_restart(page: bytes) -> Restart:
    if page[:4] not in (b"RSTR", b"CHKD"):
        raise NtfsError("no RSTR restart page")
    buf = apply_fixup(page, page[:4])
    sys_ps, log_ps, ra = struct.unpack_from("<IIH", buf, 16)
    minor, major = struct.unpack_from("<hh", buf, 26)
    if ra + 48 > len(buf):
        raise NtfsError("restart area outside the page")
    cur, nclients, _free, _used, flags = struct.unpack_from("<QHHHH", buf, ra)
    carr = struct.unpack_from("<H", buf, ra + 22)[0]
    fsize, = struct.unpack_from("<Q", buf, ra + 24)
    data_off = struct.unpack_from("<H", buf, ra + 38)[0]
    rst = Restart(sys_ps, log_ps, f"{major}.{minor}", cur, bool(flags & 2), fsize, data_off or 64)
    for i in range(min(nclients, max(0, len(buf) - ra - carr) // 160)):
        c = ra + carr + i * 160
        if c + 160 > len(buf):
            break
        n = min(struct.unpack_from("<I", buf, c + 28)[0], 128)
        rst.clients.append(bytes(buf[c + 32:c + 32 + n]).decode("utf-16-le", "replace"))
    return rst


def _index_name(data: bytes) -> FileName | None:
    if len(data) < 16 + 66:
        return None
    klen = struct.unpack_from("<H", data, 10)[0]
    if klen < 66 or 16 + klen > len(data):
        return None
    return _filename(data[16:16 + klen])


def _record_names(data: bytes) -> list[FileName]:
    """$FILE_NAME attributes of a logged file record (no fixups were applied to it)."""
    out: list[FileName] = []
    if len(data) < 24 or data[:4] != b"FILE":
        return out
    off = struct.unpack_from("<H", data, 20)[0]
    while off + 24 <= len(data):
        typ, length = struct.unpack_from("<II", data, off)
        if typ == 0xFFFFFFFF or length < 24 or off + length > len(data):
            break
        if typ == 0x30 and data[off + 8] == 0:
            vlen, vofs = struct.unpack_from("<IH", data, off + 16)
            if vofs + vlen <= length:
                out.append(_filename(data[off + vofs:off + vofs + vlen]))
        off += length
    return out


def _names(op: int, data: bytes) -> list[FileName]:
    try:
        if op in INDEX_ADD or op in INDEX_DEL:
            fn = _index_name(data)
            return [fn] if fn else []
        if op == INIT_FRS:
            return _record_names(data)
    except NtfsError:
        pass
    return []


def parse_client_data(lsn: int, prev: int, tx: int, cd: bytes) -> LogRecord | None:
    if len(cd) < 32:
        return None
    redo, undo, ro, rl, uo, ul, tattr, nlcn = struct.unpack_from("<8H", cd, 0)
    vcn = struct.unpack_from("<Q", cd, 24)[0]
    names: list[tuple[str, FileName]] = []
    for src, op, o, n in (("redo", redo, ro, rl), ("undo", undo, uo, ul)):
        if n and o + n <= len(cd):
            names += [(src, fn) for fn in _names(op, cd[o:o + n])]
    return LogRecord(lsn, prev, tx, redo, undo, tattr, vcn, tuple(names))


def parse_page(page: bytes, data_offset: int, *, on_incomplete: Callable[[int, int], None] | None = None
               ) -> Iterator[LogRecord]:
    """Log records wholly inside one RCRD page."""
    buf = apply_fixup(page, b"RCRD")
    if _ntfs_page and data_offset >= 0 and len(buf) >= 26:
        for off, lsn, prev, tx, dlen, incomplete in _ntfs_page(bytes(buf), data_offset):
            if incomplete:
                if on_incomplete is not None:
                    on_incomplete(off, lsn)
                return
            record = parse_client_data(lsn, prev, tx, bytes(buf[off + 48:off + 48 + dlen]))
            if record is not None:
                yield record
        return
    nxt = struct.unpack_from("<H", buf, 24)[0]
    end = min(len(buf), max(nxt, data_offset) + 0x30) if nxt else len(buf)
    off = data_offset
    while off + 0x30 <= end:
        lsn, prev, _undo_next, dlen, _cid, rtype, tx, flags = struct.unpack_from("<QQQIIIIH", buf, off)
        if lsn == 0:
            break
        size = (0x30 + dlen + 7) & ~7
        if flags & 1 or off + size > len(buf):
            if on_incomplete is not None:
                on_incomplete(off, lsn)
            break  # continues on the next page
        if rtype == 1:
            rec = parse_client_data(lsn, prev, tx, bytes(buf[off + 0x30:off + 0x30 + dlen]))
            if rec is not None:
                yield rec
        off += size


def iter_logfile(read: Reader, size: int, errors: list[str]) -> tuple[Restart | None, Iterator[LogRecord]]:
    head = read(0, 4096)
    if len(head) != min(size, 4096):
        errors.append("$LogFile: short read of the restart page; records could not be checked")
        return None, iter(())
    if not head.strip(b"\xff"):
        return None, iter(())  # mkntfs fills the log with 0xFF until Windows first mounts the volume
    try:
        rst = parse_restart(head)
    except NtfsError as exc:
        errors.append(f"$LogFile: {exc}")
        return None, iter(())
    ps = rst.log_page_size if rst.log_page_size in (4096, 8192, 16384, 65536) else 4096

    def gen() -> Iterator[LogRecord]:
        seen: OrderedDict[int, None] = OrderedDict()
        evicted = False
        for pos in range(4 * ps, size - ps + 1, ps):  # 2 restart pages + 2 tail-copy pages first
            page = read(pos, ps)
            if len(page) != ps:
                errors.append(f"$LogFile page at byte {pos}: short read ({len(page)} of {ps} bytes)")
                continue
            if page[:4] != b"RCRD":
                continue
            try:
                page_warnings = []
                for rec in parse_page(page, rst.data_offset, on_incomplete=lambda off, lsn, warnings=page_warnings: warnings.append((off, lsn))):
                    if rec.lsn in seen:
                        seen.move_to_end(rec.lsn)
                        continue
                    seen[rec.lsn] = None
                    if len(seen) > RECENT_LSNS:
                        seen.popitem(last=False)
                        if not evicted:
                            errors.append("$LogFile: all single-page records are considered; duplicate LSNs "
                                          "older than the recent-record cache may appear more than once")
                            evicted = True
                    yield rec
                errors.extend(f"$LogFile record at byte {pos + off}, LSN {lsn}: spans multiple pages; not decoded"
                              for off, lsn in page_warnings)
            except (NtfsError, struct.error) as exc:
                errors.append(f"$LogFile page at {pos}: {exc}")
        if size % ps:
            errors.append(f"$LogFile: {size % ps} trailing bytes do not form a complete page")

    return rst, gen()


def _action(op: int) -> str:
    return "index_add" if op in INDEX_ADD else "index_delete" if op in INDEX_DEL else "record_init"


def scan_logfile(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    try:
        st = fs.stat(PATH)
    except (OSError, LookupError, ValueError):
        return
    if st.kind != "file" or st.size < 8192:
        return
    rst, recs = iter_logfile(lambda o, n: fs.read(PATH, o, n), st.size, errors)
    if rst is None:
        return
    yield Artifact(MODULE, "logfile_restart", PATH, None, {
        "severity": "info", "current_lsn": rst.current_lsn, "clean_dismount": rst.clean, "version": rst.version,
        "log_page_size": rst.log_page_size, "file_size": rst.file_size, "clients": rst.clients})
    from analizator.plugins.standard.ntfs_mft import mft_paths

    paths = mft_paths(fs, errors)
    for r in recs:
        for src, fn in r.names:
            op = r.redo if src == "redo" else r.undo
            parent = paths.parent_path(fn.parent) if paths else "/$OrphanFiles"
            data: dict[str, Any] = {"severity": "info", "lsn": r.lsn, "transaction": r.transaction,
                                    "redo_op": op_name(r.redo), "undo_op": op_name(r.undo), "from": src,
                                    "action": _action(op), "name": fn.name,
                                    "parent_record": ref_split(fn.parent)[0], "parent_sequence": ref_split(fn.parent)[1],
                                    "size": fn.real_size,
                                    **{f"fn_{k}_ns": v for k, v in fn.times.items()},
                                    "timestamp_source": "fn_c"}
            yield Artifact(MODULE, "logfile_name", parent.rstrip("/") + "/" + fn.name, fn.times.get("c"), data)
