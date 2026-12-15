# FILE: src/analizator/fs/iso9660.py
"""FileSystem over ISO 9660 with Joliet and Rock Ridge (T-069), own read-only parser.

pytsk3 reads ISO 9660 but loses times and mangles non-ASCII Joliet/Rock Ridge names, so this
parser is used instead. Name source: Rock Ridge NM (primary tree) when present, else Joliet
(UCS-2), else the 8.3-style primary names without ";1". Rock Ridge PX (mode), TF (times), SL
(symlinks), CE (continuation areas) and CL/RE (relocated deep directories) are followed.
Multi-extent files are joined. Every length and location is bounds-checked.
"""
import struct
from collections.abc import Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any

from analizator.contracts.types import FileEntry

SECTOR = 2048
VD_START = 16
MAX_VD = 64
MAX_DIR = 32 << 20
MAX_DEPTH = 256
JOLIET = (b"%/@", b"%/C", b"%/E")
S_IFMT, S_IFDIR, S_IFLNK, S_IFREG = 0o170000, 0o040000, 0o120000, 0o100000


class IsoError(ValueError):
    pass


def is_iso9660(src: Any, size: int) -> bool:
    return size >= (VD_START + 1) * SECTOR and src.read_at(VD_START * SECTOR + 1, 5) == b"CD001"


def _rec_time(raw: bytes) -> int | None:
    if len(raw) < 7 or raw[0] == 0 or not (1 <= raw[1] <= 12 and 1 <= raw[2] <= 31):
        return None
    try:
        dt = datetime(1900 + raw[0], raw[1], raw[2], min(raw[3], 23), min(raw[4], 59), min(raw[5], 59), tzinfo=UTC)
    except ValueError:
        return None
    dt -= timedelta(minutes=15 * struct.unpack("b", raw[6:7])[0])
    return int(dt.timestamp()) * 1_000_000_000


def _long_time(raw: bytes) -> int | None:
    """17-byte dec-datetime (Rock Ridge TF LONG_FORM)."""
    try:
        txt = raw[:16].decode("ascii")
        dt = datetime(int(txt[0:4]), int(txt[4:6]), int(txt[6:8]), int(txt[8:10]), int(txt[10:12]),
                      int(txt[12:14]), int(txt[14:16]) * 10_000, tzinfo=UTC)
    except (ValueError, UnicodeDecodeError):
        return None
    dt -= timedelta(minutes=15 * struct.unpack("b", raw[16:17])[0])
    return int(dt.timestamp() * 1_000_000) * 1000


@dataclass(slots=True)
class Rec:
    name: str
    extents: list[tuple[int, int]]  # (block, length)
    is_dir: bool
    mtime: int | None
    mode: int | None = None
    atime: int | None = None
    ctime: int | None = None
    btime: int | None = None
    link: bytes | None = None
    relocated: bool = False  # RE: shown at its CL parent instead
    child: int | None = None  # CL: real location of a relocated directory
    raw: dict[str, bytes] = field(default_factory=dict)

    @property
    def size(self) -> int:
        return len(self.link) if self.link is not None else sum(n for _, n in self.extents)


class Iso9660FileSystem:
    fs_type = "iso9660"

    def __init__(self, src: Any, offset: int, length: int) -> None:
        self.errors: list[str] = []
        self._src, self._off, self._len = src, offset, length
        primary, joliet = self._descriptors()
        self._joliet = False
        self.rock_ridge = self._has_rock_ridge(primary)
        root = primary if self.rock_ridge or joliet is None else joliet
        self._joliet = root is joliet
        self._root = self._root_rec(root)
        self.volume_name = root[40:72].decode("utf-16-be" if self._joliet else "ascii", "replace").strip(" \0")
        self._cache: dict[str, Rec] = {}

    def _read(self, off: int, n: int) -> bytes:
        if off < 0 or n < 0 or off + n > self._len:
            raise IsoError(f"read outside the image at {off}")
        return bytes(self._src.read_at(self._off + off, n))

    def _descriptors(self) -> tuple[bytes, bytes | None]:
        primary = joliet = None
        for i in range(VD_START, VD_START + MAX_VD):
            vd = self._read(i * SECTOR, SECTOR)
            if vd[1:6] != b"CD001" or vd[0] == 255:
                break
            if vd[0] == 1 and primary is None:
                primary = vd
            elif vd[0] == 2 and vd[88:91] in JOLIET and joliet is None:
                joliet = vd
        if primary is None:
            raise IsoError("no primary volume descriptor")
        if struct.unpack_from("<H", primary, 128)[0] != SECTOR:
            raise IsoError("logical block size other than 2048 is not supported")
        return primary, joliet

    def _root_rec(self, vd: bytes) -> Rec:
        rec = self._record(vd[156:190], joliet=False)
        if rec is None:
            raise IsoError("bad root directory record")
        return rec

    def _has_rock_ridge(self, primary: bytes) -> bool:
        root = self._record(primary[156:190], joliet=False)
        if root is None:
            return False
        first = self._dir_records(root, raw=True)
        return bool(first) and any(sig in ("SP", "RR", "NM", "PX") for sig in first[0].raw)

    def _record(self, buf: bytes, joliet: bool) -> Rec | None:
        if len(buf) < 34 or buf[0] < 34 or buf[0] > len(buf):
            return None
        blk, size = struct.unpack_from("<I", buf, 2)[0], struct.unpack_from("<I", buf, 10)[0]
        flags, nlen = buf[25], buf[32]
        if 33 + nlen > buf[0]:
            return None
        ident = buf[33:33 + nlen]
        if ident in (b"\0", b"\1"):
            name = ident.decode("latin-1")
        elif joliet:
            name = ident[: nlen & ~1].decode("utf-16-be", "replace")
        else:
            name = ident.decode("latin-1")
        name = name.split(";", 1)[0] if ";" in name else name
        if not flags & 2 and name.endswith(".") and len(name) > 1:
            name = name[:-1]
        rec = Rec(name, [(blk, size)], bool(flags & 2), _rec_time(buf[18:25]))
        rec.raw["flags"] = bytes([flags])
        su_start = 33 + nlen + (1 - nlen % 2)
        self._susp(rec, buf[su_start:buf[0]], 0)
        return rec

    def _susp(self, rec: Rec, su: bytes, depth: int) -> None:
        pos, nm = 0, b""
        while pos + 4 <= len(su) and depth < 8:
            sig, ln = su[pos:pos + 2], su[pos + 2]
            if ln < 4 or pos + ln > len(su):
                break
            data = su[pos + 4:pos + ln]
            rec.raw.setdefault(sig.decode("latin-1"), data)
            if sig == b"NM" and data:
                nm += data[1:]
                if not data[0] & 1:
                    rec.name = nm.decode("utf-8", "replace") if nm else rec.name
            elif sig == b"PX" and len(data) >= 8:
                rec.mode = struct.unpack_from("<I", data, 0)[0]
            elif sig == b"TF" and data:
                self._tf(rec, data)
            elif sig == b"SL" and data:
                rec.link = (rec.link or b"") + _sl(data[1:], rec.link is not None)
            elif sig == b"CL" and len(data) >= 4:
                rec.child = struct.unpack_from("<I", data, 0)[0]
            elif sig == b"RE":
                rec.relocated = True
            elif sig == b"CE" and len(data) >= 24:
                blk, off, n = (struct.unpack_from("<I", data, i)[0] for i in (0, 8, 16))
                if n <= SECTOR:
                    self._susp(rec, self._read(blk * SECTOR + off, n), depth + 1)
            elif sig == b"ST":
                break
            pos += ln

    @staticmethod
    def _tf(rec: Rec, data: bytes) -> None:
        flags, step, pos = data[0], 17 if data[0] & 0x80 else 7, 1
        for bit, attr in ((1, "btime"), (2, "mtime"), (4, "atime"), (8, "ctime")):
            if flags & bit and pos + step <= len(data):
                raw = data[pos:pos + step]
                setattr(rec, attr, _long_time(raw) if step == 17 else _rec_time(raw))
                pos += step

    def _dir_records(self, d: Rec, raw: bool = False) -> list[Rec]:
        blk, size = d.extents[0] if d.child is None else (d.child, 0)
        if d.child is not None:  # relocated directory: its "." record gives the size
            size = struct.unpack_from("<I", self._read(blk * SECTOR, 34), 10)[0]
        if size > MAX_DIR:
            raise IsoError("directory too large")
        data = self._read(blk * SECTOR, size)
        out: list[Rec] = []
        pos = 0
        while pos < len(data):
            ln = data[pos]
            if ln == 0:
                pos = (pos // SECTOR + 1) * SECTOR  # records never cross a sector
                continue
            rec = self._record(data[pos:pos + ln], self._joliet and not raw)
            if rec is None:
                self.errors.append(f"bad directory record at block {blk} offset {pos}")
                break
            if raw or rec.name not in ("\0", "\1"):
                if out and not raw and out[-1].raw.get("flags", b"\0")[0] & 0x80 and out[-1].name == rec.name:
                    out[-1].extents += rec.extents  # multi-extent file
                    out[-1].raw["flags"] = rec.raw["flags"]
                else:
                    out.append(rec)
            pos += ln
        return out

    def _children(self, d: Rec) -> list[Rec]:
        return [r for r in self._dir_records(d) if not r.relocated]

    def _resolve(self, path: str) -> tuple[str, Rec]:
        norm = "/" + path.strip("/")
        if norm in self._cache:
            return norm, self._cache[norm]
        rec = self._root
        for part in [p for p in norm.split("/") if p]:
            match = [r for r in self._children(rec) if r.name == part]
            if not match:
                raise FileNotFoundError(path)
            rec = match[0]
        if len(self._cache) > 256:
            self._cache.clear()
        self._cache[norm] = rec
        return norm, rec

    def _entry(self, path: str, r: Rec) -> FileEntry:
        is_dir = r.is_dir or r.child is not None
        kind = "dir" if is_dir else "symlink" if r.link is not None else "file"
        if r.mode is not None and (r.mode & S_IFMT) not in (S_IFDIR, S_IFLNK, S_IFREG, 0):
            kind = "other"
        inode = r.child or r.extents[0][0]
        return FileEntry(path, inode, kind, 0 if is_dir else r.size, True,  # type: ignore[arg-type]
                         r.mtime, r.atime, r.ctime, r.btime)

    def walk(self, path: str = "/") -> Iterator[FileEntry]:
        norm, rec = self._resolve(path)
        stack, seen = [(rec, norm, 0)], {rec.child or rec.extents[0][0]}
        while stack:
            d, dpath, depth = stack.pop()
            subdirs = []
            for r in self._children(d):
                child = dpath.rstrip("/") + "/" + r.name
                entry = self._entry(child, r)
                yield entry
                if entry.kind == "dir" and entry.inode not in seen:
                    seen.add(entry.inode)
                    if depth < MAX_DEPTH:
                        subdirs.append((r, child, depth + 1))
                    else:
                        self.errors.append(f"max depth reached at {child}")
            stack.extend(reversed(subdirs))

    def stat(self, path: str) -> FileEntry:
        norm, rec = self._resolve(path)
        return self._entry(norm, rec)

    def read(self, path: str, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        _, r = self._resolve(path)
        if r.link is not None:
            return r.link[offset:offset + size]
        out, pos = bytearray(), 0
        for blk, ln in r.extents:
            if size <= 0:
                break
            if pos + ln > offset:
                skip = max(0, offset - pos)
                take = min(ln - skip, size)
                out += self._read(blk * SECTOR + skip, take)
                offset += take
                size -= take
            pos += ln
        return bytes(out)

    def xattrs(self, path: str) -> dict[str, bytes]:
        return {}


def _sl(data: bytes, cont: bool) -> bytes:
    """Rock Ridge SL component records -> path bytes."""
    parts, pos = [], 0
    while pos + 2 <= len(data):
        flags, ln = data[pos], data[pos + 1]
        comp = data[pos + 2:pos + 2 + ln]
        parts.append(b"." if flags & 2 else b".." if flags & 4 else b"" if flags & 8 else comp)
        pos += 2 + ln
    out = b"/".join(parts)
    return (b"/" if cont else b"") + out
