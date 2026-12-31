# FILE: src/analizator/artifacts/ntfs_record.py
"""NTFS FILE record parser (T-052a): fixups, header, resident attributes, $FILE_NAME and $DATA streams.

Input is untrusted: every offset is bounds-checked and a malformed record raises NtfsError, never
IndexError/struct.error. Times are int ns since the Unix epoch (None for a zero FILETIME).
Sources: Microsoft "NTFS on-disk structures" (FILE_RECORD_SEGMENT_HEADER, ATTRIBUTE_RECORD_HEADER),
libyal/libfsntfs documentation, Brian Carrier "File System Forensic Analysis" ch. 13.
"""
import struct
from dataclasses import dataclass, field

from analizator.native_core import kernel
from analizator.timeutil import from_filetime

_native_filename = kernel("ntfs_filename")
_native_times = kernel("ntfs_times")
_fixup = kernel("fixup")
_stream_attributes = kernel("stream_attributes")
_file_attributes = kernel("file_attributes")
SECTOR = 512
REF_MASK = (1 << 48) - 1
ATTR_NAMES = {0x10: "$STANDARD_INFORMATION", 0x20: "$ATTRIBUTE_LIST", 0x30: "$FILE_NAME", 0x40: "$OBJECT_ID",
              0x50: "$SECURITY_DESCRIPTOR", 0x60: "$VOLUME_NAME", 0x70: "$VOLUME_INFORMATION", 0x80: "$DATA",
              0x90: "$INDEX_ROOT", 0xA0: "$INDEX_ALLOCATION", 0xB0: "$BITMAP", 0xC0: "$REPARSE_POINT",
              0xD0: "$EA_INFORMATION", 0xE0: "$EA", 0x100: "$LOGGED_UTILITY_STREAM"}
NAMESPACES = {0: "POSIX", 1: "Win32", 2: "DOS", 3: "Win32&DOS"}
FILE_ATTRS = ((0x1, "readonly"), (0x2, "hidden"), (0x4, "system"), (0x20, "archive"), (0x40, "device"),
              (0x100, "temporary"), (0x200, "sparse"), (0x400, "reparse"), (0x800, "compressed"),
              (0x1000, "offline"), (0x2000, "not_indexed"), (0x4000, "encrypted"),
              (0x10000000, "directory"), (0x20000000, "index_view"))


class NtfsError(ValueError):
    """Malformed NTFS structure."""


def ft(v: int) -> int | None:
    return from_filetime(v) if v else None


def ref_split(ref: int) -> tuple[int, int]:
    """(record number, sequence) of a 64-bit file reference."""
    return ref & REF_MASK, ref >> 48


def attr_flags(v: int) -> list[str]:
    return [n for bit, n in FILE_ATTRS if v & bit]


def apply_fixup(buf: bytes, sig: bytes) -> bytearray:
    """Copy of a multi-sector record with the update sequence array applied (FILE, INDX, RCRD, RSTR)."""
    if len(buf) < 8 or buf[:4] != sig:
        raise NtfsError(f"no {sig.decode()} signature")
    if _fixup and type(buf) is bytes:
        try:
            return _fixup(buf)
        except ValueError as exc:
            raise NtfsError(str(exc)) from exc
    ofs, count = struct.unpack_from("<HH", buf, 4)
    if count < 1 or ofs + count * 2 > len(buf) or (count - 1) * SECTOR > len(buf):
        raise NtfsError("bad update sequence array")
    out = bytearray(buf)
    usn = buf[ofs:ofs + 2]
    for i in range(1, count):
        end = i * SECTOR
        if out[end - 2:end] != usn:
            raise NtfsError(f"fixup mismatch in sector {i - 1} (torn write)")
        out[end - 2:end] = buf[ofs + 2 * i:ofs + 2 * i + 2]
    return out


@dataclass(slots=True)
class FileName:
    parent: int
    name: str
    namespace: str
    times: dict[str, int | None]  # b (created), m, c (MFT change), a
    real_size: int
    flags: int


@dataclass(frozen=True, slots=True)
class StreamMapping:
    first_vcn: int
    last_vcn: int
    allocated_bytes: int
    pairs: bytes


@dataclass(slots=True)
class Stream:
    name: str
    size: int
    resident: bool
    data: bytes | None = None  # resident content only
    mapping: StreamMapping | None = None


@dataclass(slots=True)
class Record:
    number: int
    sequence: int
    in_use: bool
    is_dir: bool
    base: int
    links: int
    lsn: int
    si: dict[str, int | None] | None = None
    si_flags: int = 0
    names: list[FileName] = field(default_factory=list)
    streams: list[Stream] = field(default_factory=list)
    attr_types: list[int] = field(default_factory=list)
    volume_name: str | None = None
    volume_version: str | None = None
    volume_flags: int | None = None
    object_id: str | None = None

    def best_name(self) -> FileName | None:
        """Win32 name preferred over DOS 8.3 (namespace 2)."""
        good = [n for n in self.names if n.namespace != "DOS"] or self.names
        return good[0] if good else None


def _times(v: bytes, off: int) -> dict[str, int | None]:
    if _native_times and off == 0 and type(v) is bytes and len(v) >= 32:
        b, m, c, a = _native_times(v)
        return {"b": b, "m": m, "c": c, "a": a}
    b, m, c, a = struct.unpack_from("<4Q", v, off)
    return {"b": ft(b), "m": ft(m), "c": ft(c), "a": ft(a)}


def _filename(v: bytes) -> FileName:
    if _native_filename and type(v) is bytes:
        result = _native_filename(v)
        if result is not None:
            parent, name, ns, (b, m, c, a), size, flags = result
            return FileName(parent, name, NAMESPACES.get(ns, str(ns)),
                            {"b": b, "m": m, "c": c, "a": a}, size, flags)
    if len(v) < 66:
        raise NtfsError("short $FILE_NAME")
    n = v[64]
    if 66 + 2 * n > len(v):
        raise NtfsError("$FILE_NAME name past attribute")
    size, flags = struct.unpack_from("<Q", v, 48)[0], struct.unpack_from("<I", v, 56)[0]
    name = v[66:66 + 2 * n].decode("utf-16-le", "replace")
    return FileName(struct.unpack_from("<Q", v, 0)[0], name, NAMESPACES.get(v[65], str(v[65])),
                    _times(v, 8), size, flags)


def _resident(rec: Record, typ: int, name: str, v: bytes) -> None:
    if typ == 0x10 and len(v) >= 36:
        rec.si = _times(v, 0)
        rec.si_flags = struct.unpack_from("<I", v, 32)[0]
    elif typ == 0x30:
        rec.names.append(_filename(v))
    elif typ == 0x80:
        rec.streams.append(Stream(name, len(v), True, bytes(v)))
    elif typ == 0x60:
        rec.volume_name = v.decode("utf-16-le", "replace")
    elif typ == 0x70 and len(v) >= 12:
        rec.volume_version, rec.volume_flags = f"{v[8]}.{v[9]}", struct.unpack_from("<H", v, 10)[0]
    elif typ == 0x40 and len(v) >= 16:
        import uuid

        rec.object_id = str(uuid.UUID(bytes_le=bytes(v[:16])))


def parse_record(raw: bytes, number: int | None = None, *, mapping_for: str | None = None) -> Record:
    """One FILE record (record size bytes). number: its index in $MFT when the header lacks it."""
    buf = apply_fixup(raw, b"FILE")
    if len(buf) < 48:
        raise NtfsError("short FILE record")
    lsn, seq, links, aofs, flags, used = struct.unpack_from("<QHHHHI", buf, 8)
    base = struct.unpack_from("<Q", buf, 32)[0]
    if aofs >= 44:
        number = struct.unpack_from("<I", buf, 44)[0] if number is None else number
    rec = Record(number or 0, seq, bool(flags & 1), bool(flags & 2), base, links, lsn)
    end = min(used, len(buf))
    if mapping_for is not None and not 48 <= aofs < used <= len(buf):
        raise NtfsError("invalid FILE record bounds")
    if _file_attributes and mapping_for is None and 48 <= aofs < used <= len(buf) <= 4096:
        attrs = _file_attributes(buf, aofs, end)
        if attrs is not None:
            for typ, value in attrs:
                rec.attr_types.append(typ)
                if isinstance(value, int):
                    rec.streams.append(Stream("", value, False))
                else:
                    _resident(rec, typ, "", value)
            return rec
    if _stream_attributes and 48 <= aofs < used <= len(buf) <= 65536:
        try:
            streams = _stream_attributes(bytes(buf[aofs:end]), mapping_for)
        except UnicodeEncodeError:  # Python strings may contain isolated surrogates
            streams = None
        if streams is not None:
            for typ, name, value, runs in streams:
                rec.attr_types.append(typ)
                if isinstance(value, int):
                    rec.streams.append(Stream(name, value, False, mapping=StreamMapping(*runs) if runs else None))
                else:
                    _resident(rec, typ, name, value)
            return rec
    off = aofs
    while off + (16 if mapping_for is None else 4) <= end:
        typ, = struct.unpack_from("<I", buf, off)
        if typ == 0xFFFFFFFF:
            return rec
        if off + 16 > end:
            break
        length, = struct.unpack_from("<I", buf, off + 4)
        if length < 16 or off + length > end:
            raise NtfsError(f"attribute at {off} overruns the record")
        nonres, nlen, nofs = buf[off + 8], buf[off + 9], struct.unpack_from("<H", buf, off + 10)[0]
        name_end = nofs + 2 * nlen
        if mapping_for is not None and nlen and not 16 <= nofs < name_end <= length:
            raise NtfsError("invalid NTFS attribute name bounds")
        name = bytes(buf[off + nofs:off + name_end]).decode("utf-16-le", "replace") if nlen else ""
        rec.attr_types.append(typ)
        if nonres:
            if length >= 64 and typ == 0x80:
                mapping = None
                if mapping_for is not None and name == mapping_for:
                    first, last, pairs_ofs = struct.unpack_from("<QQH", buf, off + 16)
                    flags, = struct.unpack_from("<H", buf, off + 12)
                    if (nonres != 1 or flags & 0x4001 or (nlen and nofs < 64)
                            or not max(64, name_end if nlen else 0) <= pairs_ofs < length):
                        raise NtfsError("invalid NTFS mapping header")
                    allocated, = struct.unpack_from("<Q", buf, off + 40)
                    mapping = StreamMapping(first, last, allocated, bytes(buf[off + pairs_ofs:off + length]))
                rec.streams.append(Stream(name, struct.unpack_from("<Q", buf, off + 48)[0], False,
                                          mapping=mapping))
        elif length >= 24:
            vlen, vofs = struct.unpack_from("<IH", buf, off + 16)
            if vofs + vlen > length:
                raise NtfsError(f"resident value of attribute {typ:#x} overruns it")
            _resident(rec, typ, name, bytes(buf[off + vofs:off + vofs + vlen]))
        off += length
    if mapping_for is not None:
        raise NtfsError("missing FILE attribute terminator")
    return rec


def record_size(boot_or_record: bytes) -> int:
    """Allocated size of a FILE record from its own header (offset 28); 1024 if implausible."""
    if len(boot_or_record) >= 32 and boot_or_record[:4] == b"FILE":
        size = struct.unpack_from("<I", boot_or_record, 28)[0]
        if size in (1024, 2048, 4096):
            return size
    return 1024
