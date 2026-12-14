# FILE: src/analizator/artifacts/ntfs_meta.py
"""Small NTFS metadata files (T-050e): $Boot, $AttrDef, $UpCase:$Info, $Bitmap; detector part `ntfsvol`.

Sources: Microsoft NTFS BIOS parameter block (PACKED_BOOT_SECTOR), libyal/libfsntfs documentation
($AttrDef entry, $UpCase:$Info), Carrier ch. 13.
"""
import struct
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any

from analizator.artifacts.ntfs_record import ATTR_NAMES, NtfsError

ATTRDEF_ENTRY = 160
ATTRDEF_FLAGS = ((0x02, "indexable"), (0x04, "multiple"), (0x08, "not_null"), (0x10, "indexed_unique"),
                 (0x20, "named_unique"), (0x40, "resident_only"), (0x80, "log_non_resident"))
Reader = Callable[[int, int], bytes]


@dataclass(frozen=True, slots=True)
class Boot:
    oem: str
    bytes_per_sector: int
    sectors_per_cluster: int
    total_sectors: int
    mft_lcn: int
    mftmirr_lcn: int
    record_size: int
    index_block_size: int
    serial: int
    hidden_sectors: int
    signature_ok: bool

    @property
    def cluster_size(self) -> int:
        return self.bytes_per_sector * self.sectors_per_cluster

    def serial_str(self) -> str:
        """As `vol` / `fsutil fsinfo ntfsinfo` show it (low 32 bits, XXXX-XXXX)."""
        low = self.serial & 0xFFFFFFFF
        return f"{low >> 16:04X}-{low & 0xFFFF:04X}"

    def items(self) -> list[tuple[str, Any]]:
        return [("OEM ID", self.oem), ("bytes per sector", self.bytes_per_sector),
                ("sectors per cluster", self.sectors_per_cluster), ("cluster size", self.cluster_size),
                ("total sectors", self.total_sectors), ("volume size", self.total_sectors * self.bytes_per_sector),
                ("$MFT cluster", self.mft_lcn), ("$MFTMirr cluster", self.mftmirr_lcn),
                ("FILE record size", self.record_size), ("index block size", self.index_block_size),
                ("volume serial", self.serial_str()), ("volume serial (64-bit)", f"{self.serial:016X}"),
                ("hidden sectors", self.hidden_sectors), ("0x55AA signature", self.signature_ok)]


def _size(v: int, cluster: int) -> int:
    """Clusters per record/index block: negative = 2^-v bytes."""
    s = struct.unpack("<b", bytes([v]))[0]
    return 1 << -s if s < 0 else s * cluster


def parse_boot(b: bytes) -> Boot:
    if len(b) < 512 or b[3:11] != b"NTFS    ":
        raise NtfsError("not an NTFS boot sector")
    bps, spc = struct.unpack_from("<HB", b, 11)
    spc = 1 << (256 - spc) if spc > 0x80 else spc
    if bps not in (512, 1024, 2048, 4096) or not spc:
        raise NtfsError("implausible BIOS parameter block")
    hidden, = struct.unpack_from("<I", b, 28)
    total, mft, mirr = struct.unpack_from("<QQQ", b, 40)
    serial, = struct.unpack_from("<Q", b, 72)
    cluster = bps * spc
    return Boot(b[3:11].decode("ascii").strip(), bps, spc, total, mft, mirr, _size(b[64], cluster),
                _size(b[68], cluster), serial, hidden, b[510:512] == b"\x55\xaa")


def parse_attrdef(data: bytes) -> list[dict[str, Any]]:
    out = []
    for off in range(0, len(data) - ATTRDEF_ENTRY + 1, ATTRDEF_ENTRY):
        e = data[off:off + ATTRDEF_ENTRY]
        typ, rule, coll, flags, lo, hi = struct.unpack_from("<IIIIqq", e, 128)
        if typ == 0:
            break
        name = e[:128].decode("utf-16-le", "replace").split("\0", 1)[0]
        out.append({"name": name, "type": f"{typ:#x}", "known": ATTR_NAMES.get(typ) == name,
                    "display_rule": rule, "collation": coll,
                    "flags": ",".join(n for bit, n in ATTRDEF_FLAGS if flags & bit),
                    "min_size": lo, "max_size": hi})
    return out


def parse_upcase_info(b: bytes) -> dict[str, Any]:
    """$UpCase:$Info (Windows 8+): CRC64 of $UpCase and the Windows version that wrote it."""
    if len(b) < 32:
        raise NtfsError("short $UpCase:$Info")
    size, _, crc, major, minor, build, spmaj, spmin = struct.unpack_from("<IIQIIIHH", b, 0)
    return {"size": size, "crc64": f"{crc:016X}",
            "windows_version": f"{major}.{minor}.{build}" if major else None,
            "service_pack": f"{spmaj}.{spmin}" if major else None}


def bitmap_stats(read: Reader, size: int, clusters: int | None = None) -> dict[str, Any]:
    """Allocated/free clusters from $Bitmap (one bit per cluster), streamed."""
    used = bits = 0
    total = clusters if clusters else size * 8
    pos = 0
    while pos < size and bits < total:
        chunk = read(pos, min(1 << 20, size - pos))
        if not chunk:
            break
        take = min(len(chunk) * 8, total - bits)
        value = int.from_bytes(chunk, "little") & ((1 << take) - 1)
        used += value.bit_count()
        bits += take
        pos += len(chunk)
    return {"clusters": bits, "allocated": used, "free": bits - used,
            "allocated_pct": round(100 * used / bits, 2) if bits else 0.0}
