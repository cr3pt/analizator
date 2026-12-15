# FILE: src/analizator/fs/udf_desc.py
"""UDF (ECMA-167 / OSTA UDF 1.02-2.60) on-disk descriptors, parsed from untrusted bytes (T-069).

Only what a read-only file tree needs: anchor, volume descriptor sequence (partition and logical
volume descriptors, type 1 and metadata partition maps), file set descriptor, (extended) file
entries with short/long/embedded allocation descriptors, and file identifier descriptors.
Every structure is bounds-checked; tag checksums are verified, CRCs are not (some writers get
them wrong and the content is still usable).
"""
import struct
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

TAG_PVD, TAG_AVDP, TAG_PD, TAG_LVD, TAG_TD = 1, 2, 5, 6, 8
TAG_FSD, TAG_FID, TAG_AED, TAG_FE, TAG_EFE = 256, 257, 258, 261, 266
FT_DIR, FT_FILE, FT_SYMLINK, FT_VAT20 = 4, 5, 12, 248
AD_SHORT, AD_LONG, AD_EXT, AD_EMBEDDED = 0, 1, 2, 3
EXT_RECORDED, EXT_ALLOCATED, EXT_SPARSE, EXT_NEXT = 0, 1, 2, 3
FID_DIR, FID_DELETED, FID_PARENT = 0x02, 0x04, 0x08
METADATA_MAP = b"*UDF Metadata Partition"


class UdfError(ValueError):
    pass


def check_tag(buf: bytes, want: int | tuple[int, ...] | None = None) -> int:
    if len(buf) < 16:
        raise UdfError("descriptor tag truncated")
    ident = struct.unpack_from("<H", buf, 0)[0]
    if (sum(buf[0:4]) + sum(buf[5:16])) & 0xFF != buf[4]:
        raise UdfError(f"bad tag checksum (tag {ident})")
    wanted = (want,) if isinstance(want, int) else want
    if wanted is not None and ident not in wanted:
        raise UdfError(f"unexpected tag {ident}, wanted {wanted}")
    return int(ident)


def dstring(raw: bytes) -> str:
    """d-characters (OSTA CS0): compression id 8 = 8-bit, 16 = UTF-16BE; 254/255 = 'deleted' variants."""
    if not raw:
        return ""
    cid, body = raw[0], raw[1:]
    if cid in (8, 254):
        return body.decode("latin-1")
    if cid in (16, 255):
        return body[: len(body) & ~1].decode("utf-16-be", "replace")
    raise UdfError(f"unknown d-string compression id {cid}")


def fixed_dstring(raw: bytes) -> str:
    """dstring field: last byte is the used length."""
    n = raw[-1] if raw else 0
    return dstring(raw[: min(n, len(raw) - 1)])


def timestamp_ns(raw: bytes) -> int | None:
    tz_type, year, month, day, hour, minute, second, cs, hus, us = struct.unpack("<HhBBBBBBBB", raw[:12])
    if year == 0 or not (1 <= month <= 12 and 1 <= day <= 31):
        return None
    offset = tz_type & 0xFFF
    offset = offset - 0x1000 if offset & 0x800 else offset
    try:
        dt = datetime(year, month, day, min(hour, 23), min(minute, 59), min(second, 59), tzinfo=UTC)
    except ValueError:
        return None
    if offset != -2047 and (tz_type >> 12) == 1:
        dt -= timedelta(minutes=offset)
    epoch = int((dt - datetime(1970, 1, 1, tzinfo=UTC)).total_seconds())
    return epoch * 1_000_000_000 + ((cs * 100 + hus) * 100 + us) * 1000


@dataclass(frozen=True, slots=True)
class LongAd:
    length: int
    kind: int
    block: int
    partition: int


def long_ad(raw: bytes, off: int = 0) -> LongAd:
    ln, blk, part = struct.unpack_from("<IIH", raw, off)
    return LongAd(ln & 0x3FFFFFFF, ln >> 30, blk, part)


@dataclass(frozen=True, slots=True)
class PartitionMap:
    number: int  # partition descriptor number (physical) this map refers to
    metadata_file: int | None = None  # metadata partition: location of the metadata file (physical lbn)
    virtual: bool = False  # VAT partition (CD-R/DVD-R/BD-R): blocks go through the VAT


@dataclass(slots=True)
class Volume:
    block_size: int
    partitions: dict[int, tuple[int, int]] = field(default_factory=dict)  # number -> (start, length) blocks
    maps: list[PartitionMap] = field(default_factory=list)
    fsd: LongAd | None = None
    name: str = ""


def parse_pd(buf: bytes, vol: Volume) -> None:
    number, start, length = struct.unpack_from("<H", buf, 22)[0], *struct.unpack_from("<II", buf, 188)
    vol.partitions[number] = (start, length)


def parse_lvd(buf: bytes, vol: Volume, errors: list[str]) -> None:
    if len(buf) < 440:
        raise UdfError("logical volume descriptor truncated")
    vol.name = fixed_dstring(buf[84:212])
    lbs = struct.unpack_from("<I", buf, 212)[0]
    if lbs != vol.block_size:
        raise UdfError(f"logical block size {lbs} differs from sector size {vol.block_size}")
    vol.fsd = long_ad(buf, 248)
    table_len, count = struct.unpack_from("<II", buf, 264)
    maps, pos, end = [], 440, min(len(buf), 440 + table_len)
    for _ in range(min(count, 64)):
        if pos + 2 > end:
            break
        mtype, mlen = buf[pos], buf[pos + 1]
        if mlen < 6 or pos + mlen > end:
            raise UdfError("bad partition map length")
        if mtype == 1:
            maps.append(PartitionMap(struct.unpack_from("<H", buf, pos + 4)[0]))
        elif mtype == 2 and buf[pos + 5:pos + 5 + len(METADATA_MAP)] == METADATA_MAP and mlen >= 52:
            num, loc = struct.unpack_from("<HI", buf, pos + 38)
            maps.append(PartitionMap(num, loc))
        else:
            ident = buf[pos + 5:pos + 28].split(b"\0")[0].decode("ascii", "replace")
            if ident.startswith("*UDF Sparable"):
                maps.append(PartitionMap(struct.unpack_from("<H", buf, pos + 38)[0]))
                errors.append("sparable partition: remapped (defective) packets are not followed")
            elif ident.startswith("*UDF Virtual Partition"):
                maps.append(PartitionMap(struct.unpack_from("<H", buf, pos + 38)[0], virtual=True))
            else:
                raise UdfError(f"unsupported partition map {mtype} {ident!r}")
        pos += mlen
    vol.maps = maps


@dataclass(slots=True)
class Entry:
    file_type: int
    size: int
    ad_type: int
    ads: bytes  # allocation descriptors, or the data itself (embedded)
    mtime: int | None
    atime: int | None
    ctime: int | None
    btime: int | None
    uid: int
    gid: int
    links: int
    partition: int  # map index the short_ad refer to
    eas: bytes = b""


def parse_entry(buf: bytes, partition: int) -> Entry:
    tag = check_tag(buf, (TAG_FE, TAG_EFE))
    if len(buf) < 176:
        raise UdfError("file entry truncated")
    file_type, flags = buf[16 + 11], struct.unpack_from("<H", buf, 16 + 18)[0]
    uid, gid = struct.unpack_from("<II", buf, 36)
    links = struct.unpack_from("<H", buf, 48)[0]
    size = struct.unpack_from("<Q", buf, 56)[0]
    if tag == TAG_FE:
        atime, mtime, ctime, btime = (timestamp_ns(buf[72:84]), timestamp_ns(buf[84:96]),
                                      timestamp_ns(buf[96:108]), None)
        l_ea, l_ad = struct.unpack_from("<II", buf, 168)
        base = 176
    else:
        if len(buf) < 216:
            raise UdfError("extended file entry truncated")
        atime, mtime, btime, ctime = (timestamp_ns(buf[80:92]), timestamp_ns(buf[92:104]),
                                      timestamp_ns(buf[104:116]), timestamp_ns(buf[116:128]))
        l_ea, l_ad = struct.unpack_from("<II", buf, 208)
        base = 216
    if base + l_ea + l_ad > len(buf):
        raise UdfError("file entry descriptors overflow the block")
    eas = buf[base:base + l_ea]
    ads = buf[base + l_ea:base + l_ea + l_ad]
    return Entry(file_type, size, flags & 7, ads, mtime, atime, ctime, btime, uid, gid, links, partition, eas)


@dataclass(frozen=True, slots=True)
class Fid:
    name: str
    flags: int
    icb: LongAd


def parse_fids(data: bytes, errors: list[str]) -> list[Fid]:
    out, pos = [], 0
    while pos + 38 <= len(data):
        try:
            check_tag(data[pos:pos + 16], TAG_FID)
        except UdfError as exc:
            errors.append(f"directory: {exc} at {pos}")
            break
        flags, l_fi = data[pos + 18], data[pos + 19]
        icb = long_ad(data, pos + 20)
        l_iu = struct.unpack_from("<H", data, pos + 36)[0]
        start = pos + 38 + l_iu
        if start + l_fi > len(data):
            errors.append("directory: file identifier overflows the directory")
            break
        name = dstring(data[start:start + l_fi]) if not flags & FID_PARENT else ".."
        out.append(Fid(name, flags, icb))
        pos += (38 + l_iu + l_fi + 3) & ~3
    return out
