# FILE: src/analizator/fs/udf.py
"""FileSystem (contracts.protocols) over a UDF volume: DVD/Blu-ray images, UDF USB disks (T-069).

pytsk3 has no UDF, so this is an own read-only parser (fs/udf_desc.py). Supported: sector sizes
512-4096, type 1 and metadata partitions (UDF 2.50+), sparable partitions without remapping,
FE and EFE, short/long/embedded allocation descriptors with continuation extents, deleted file
identifiers (allocated=False). Virtual (VAT) partitions of CD-R/DVD-R are refused.
"""
import struct
from bisect import bisect_right
from collections.abc import Iterator
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.fs.udf_desc import (
    AD_EMBEDDED,
    AD_LONG,
    AD_SHORT,
    EXT_NEXT,
    EXT_RECORDED,
    FID_DELETED,
    FID_DIR,
    FID_PARENT,
    FT_DIR,
    FT_FILE,
    FT_SYMLINK,
    FT_VAT20,
    TAG_AED,
    TAG_AVDP,
    TAG_FSD,
    TAG_LVD,
    TAG_PD,
    TAG_TD,
    Entry,
    LongAd,
    UdfError,
    Volume,
    check_tag,
    long_ad,
    parse_entry,
    parse_fids,
    parse_lvd,
    parse_pd,
)

SECTOR_SIZES = (2048, 512, 4096, 1024)
VRS_START = 32768
MAX_DIR = 64 << 20
MAX_EXTENTS = 1 << 20
MAX_AED = 1 << 16
MAX_DEPTH = 256
MAX_VDS = 256
VAT_SCAN = 1 << 20  # blocks of zero tail to skip looking for the VAT
CHUNK_BLOCKS = 512
MAX_VAT = 64 << 20


def is_udf(src: Any, size: int) -> bool:
    """Volume recognition sequence: an NSR02/NSR03 descriptor after BEA01."""
    for off in range(VRS_START, min(size, VRS_START + 64 * 2048), 2048):
        head = src.read_at(off, 6)
        if head[1:6] in (b"NSR02", b"NSR03"):
            return True
        if head[1:6] == b"TEA01":
            break
    return False


Extent = tuple[int, int, int, int]  # (type, length, map index, block)


class UdfFileSystem:
    fs_type = "udf"

    def __init__(self, src: Any, offset: int, length: int) -> None:
        self.errors: list[str] = []
        self._src, self._off, self._len = src, offset, length
        self.vol = self._volume()
        self._meta: list[tuple[int, int, int]] = []  # metadata partition: (byte start, length, phys block)
        self._vat: bytes | None = None
        if any(m.virtual for m in self.vol.maps):
            self._load_vat()
        for i, m in enumerate(self.vol.maps):
            if m.metadata_file is not None:
                self._load_metadata(i, m.metadata_file)
        if self.vol.fsd is None:
            raise UdfError("no file set descriptor")
        fsd = self._block(self.vol.fsd.partition, self.vol.fsd.block)
        check_tag(fsd, TAG_FSD)
        self._root = long_ad(fsd, 400)
        self._cache: dict[str, tuple[LongAd, Entry]] = {}

    # -- volume -------------------------------------------------------------------------------
    def _read(self, off: int, n: int) -> bytes:
        if off < 0 or off + n > self._len:
            raise UdfError(f"read outside the volume at {off}")
        return bytes(self._src.read_at(self._off + off, n))

    def _volume(self) -> Volume:
        for ss in SECTOR_SIZES:
            if 257 * ss > self._len:
                continue
            avdp = self._read(256 * ss, ss)
            try:
                check_tag(avdp, TAG_AVDP)
            except UdfError:
                continue
            if struct.unpack_from("<I", avdp, 12)[0] != 256:
                continue
            for ext in (16, 24):  # main, then reserve volume descriptor sequence
                n, loc = struct.unpack_from("<II", avdp, ext)
                try:
                    return self._vds(ss, loc, n)
                except UdfError as exc:
                    self.errors.append(f"volume descriptor sequence at {loc}: {exc}")
            break
        raise UdfError("no UDF anchor volume descriptor pointer")

    def _vds(self, ss: int, loc: int, length: int) -> Volume:
        vol = Volume(ss)
        lvd: bytes | None = None
        for i in range(min(length // ss, MAX_VDS)):
            buf = self._read((loc + i) * ss, ss)
            tag = check_tag(buf)
            if tag == TAG_PD:
                parse_pd(buf, vol)
            elif tag == TAG_LVD:
                lvd = buf
            elif tag == TAG_TD:
                break
        if lvd is None or not vol.partitions:
            raise UdfError("no logical volume or partition descriptor")
        parse_lvd(lvd, vol, self.errors)
        return vol

    def _phys(self, index: int, block: int) -> int:
        """Byte offset of a logical block of partition map `index`."""
        if not 0 <= index < len(self.vol.maps):
            raise UdfError(f"partition reference {index} out of range")
        m, bs = self.vol.maps[index], self.vol.block_size
        if m.metadata_file is not None:
            pos = block * bs
            i = bisect_right(self._meta, (pos, 1 << 62, 0)) - 1
            if i < 0 or pos >= self._meta[i][0] + self._meta[i][1]:
                raise UdfError(f"metadata block {block} not mapped")
            start, _, phys = self._meta[i]
            return self._phys(self._physical_index(m.number), phys) + (pos - start)
        if m.virtual:
            vat = self._vat or b""
            if block * 4 + 4 > len(vat):
                raise UdfError(f"virtual block {block} not in the VAT")
            phys = struct.unpack_from("<I", vat, block * 4)[0]
            if phys == 0xFFFFFFFF:
                raise UdfError(f"virtual block {block} unused")
            return self._phys(self._physical_index(m.number), phys)
        if m.number not in self.vol.partitions:
            raise UdfError(f"no partition descriptor {m.number}")
        start, plen = self.vol.partitions[m.number]
        if block >= plen:
            raise UdfError(f"block {block} beyond partition {m.number}")
        return (start + block) * bs

    def _physical_index(self, number: int) -> int:
        for i, m in enumerate(self.vol.maps):
            if m.number == number and m.metadata_file is None and not m.virtual:
                return i
        raise UdfError(f"no physical map for partition {number}")

    def _block(self, index: int, block: int) -> bytes:
        return self._read(self._phys(index, block), self.vol.block_size)

    def _load_metadata(self, index: int, loc: int) -> None:
        phys = self._physical_index(self.vol.maps[index].number)
        entry = parse_entry(self._block(phys, loc), phys)
        pos = 0
        for kind, ln, _, blk in self._extents(entry):
            if kind != EXT_RECORDED:
                raise UdfError("metadata file has unrecorded extents")
            self._meta.append((pos, ln, blk))
            pos += ln

    def _load_vat(self) -> None:
        """UDF 2.00+ VAT: an (E)FE of file type 248 in the last written block of the disc."""
        bs, phys = self.vol.block_size, None
        for i, m in enumerate(self.vol.maps):
            if not m.virtual and m.metadata_file is None:
                phys = i
        if phys is None:
            raise UdfError("virtual partition without a physical partition map")
        start, plen = self.vol.partitions[self.vol.maps[phys].number]
        last = min(start + plen, self._len // bs) - 1
        lowest = max(start, last - VAT_SCAN)
        blk = last
        while blk >= lowest:
            n = min(CHUNK_BLOCKS, blk - lowest + 1)
            chunk = self._read((blk - n + 1) * bs, n * bs)
            for j in range(n - 1, -1, -1):
                buf = chunk[j * bs:(j + 1) * bs]
                if not any(buf):
                    continue
                e = parse_entry(buf, phys)  # the last written block must be the VAT ICB
                if e.file_type != FT_VAT20:
                    raise UdfError(f"last written block is not a UDF 2.x VAT (file type {e.file_type})")
                data = self._data(e, 0, min(e.size, MAX_VAT))
                hdr = struct.unpack_from("<H", data, 0)[0] if len(data) >= 2 else len(data) + 1
                if hdr > len(data):
                    raise UdfError("VAT header longer than the VAT")
                self._vat = data[hdr:]
                return
            blk -= n
        raise UdfError("no VAT found at the end of the disc")

    # -- files --------------------------------------------------------------------------------
    def _extents(self, e: Entry) -> list[Extent]:
        out: list[Extent] = []
        ads, part, hops = e.ads, e.partition, 0
        while ads is not None and len(out) < MAX_EXTENTS:
            hops += 1
            if hops > MAX_AED:
                raise UdfError("too many allocation extent descriptors (loop?)")
            nxt: bytes | None = None
            step = 8 if e.ad_type == AD_SHORT else 16
            if e.ad_type not in (AD_SHORT, AD_LONG):
                raise UdfError(f"unsupported allocation descriptor type {e.ad_type}")
            for pos in range(0, len(ads) - step + 1, step):
                ln, blk = struct.unpack_from("<II", ads, pos)
                kind, ln = ln >> 30, ln & 0x3FFFFFFF
                ref = part if e.ad_type == AD_SHORT else struct.unpack_from("<H", ads, pos + 8)[0]
                if ln == 0:
                    break
                if kind == EXT_NEXT:
                    aed = self._block(ref, blk)
                    check_tag(aed, TAG_AED)
                    n = struct.unpack_from("<I", aed, 20)[0]
                    nxt = aed[24:24 + min(n, len(aed) - 24)]
                    break
                out.append((kind, ln, ref, blk))
            ads = nxt  # type: ignore[assignment]
        return out

    def _data(self, e: Entry, offset: int, size: int) -> bytes:
        size = max(0, min(size, e.size - offset))
        if e.ad_type == AD_EMBEDDED:
            return e.ads[offset:offset + size]
        out, pos = bytearray(), 0
        for kind, ln, ref, blk in self._extents(e):
            if size <= 0:
                break
            if pos + ln > offset:
                skip = max(0, offset - pos)
                take = min(ln - skip, size)
                out += self._read(self._phys(ref, blk) + skip, take) if kind == EXT_RECORDED else bytes(take)
                offset += take
                size -= take
            pos += ln
        return bytes(out) + bytes(max(0, size))  # descriptors shorter than the information length

    def _entry_at(self, icb: LongAd) -> Entry:
        return parse_entry(self._block(icb.partition, icb.block), icb.partition)

    def _children(self, e: Entry) -> list[Any]:
        if e.size > MAX_DIR:
            raise UdfError("directory too large")
        return [f for f in parse_fids(self._data(e, 0, e.size), self.errors) if not f.flags & FID_PARENT]

    def _resolve(self, path: str) -> tuple[str, LongAd, Entry]:
        norm = "/" + path.strip("/")
        if norm in self._cache:
            return norm, *self._cache[norm]
        icb, e = self._root, self._entry_at(self._root)
        for part in [p for p in norm.split("/") if p]:
            match = [f for f in self._children(e) if f.name == part and not f.flags & FID_DELETED]
            match = match or [f for f in self._children(e) if f.name == part]
            if not match:
                raise FileNotFoundError(path)
            icb, e = match[0].icb, self._entry_at(match[0].icb)
        if len(self._cache) > 256:
            self._cache.clear()
        self._cache[norm] = (icb, e)
        return norm, icb, e

    def _fe(self, path: str, icb: LongAd, e: Entry, allocated: bool = True) -> FileEntry:
        kind = {FT_DIR: "dir", FT_FILE: "file", FT_SYMLINK: "symlink"}.get(e.file_type, "other")
        size = 0 if kind == "dir" else e.size
        return FileEntry(path, (icb.partition << 32) | icb.block, kind, size, allocated,  # type: ignore[arg-type]
                         e.mtime, e.atime, e.ctime, e.btime)

    def walk(self, path: str = "/") -> Iterator[FileEntry]:
        norm, icb, e = self._resolve(path)
        stack = [(e, norm, 0)]
        seen = {(icb.partition, icb.block)}
        while stack:
            d, dpath, depth = stack.pop()
            subdirs = []
            for f in self._children(d):
                child = dpath.rstrip("/") + "/" + f.name
                try:
                    ce = self._entry_at(f.icb)
                except (UdfError, struct.error) as exc:
                    self.errors.append(f"cannot read {child}: {exc}")
                    continue
                entry = self._fe(child, f.icb, ce, not f.flags & FID_DELETED)
                yield entry
                key = (f.icb.partition, f.icb.block)
                if f.flags & FID_DIR and entry.kind == "dir" and key not in seen and entry.allocated:
                    seen.add(key)
                    if depth < MAX_DEPTH:
                        subdirs.append((ce, child, depth + 1))
                    else:
                        self.errors.append(f"max depth reached at {child}")
            stack.extend(reversed(subdirs))

    def stat(self, path: str) -> FileEntry:
        norm, icb, e = self._resolve(path)
        return self._fe(norm, icb, e)

    def read(self, path: str, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        _, _, e = self._resolve(path)
        return self._data(e, offset, size)

    def xattrs(self, path: str) -> dict[str, bytes]:
        _, _, e = self._resolve(path)
        return {"udf.extended_attributes": e.eas} if e.eas else {}
