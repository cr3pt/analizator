"""Read the NTFS bad-cluster map without reading the stream's logical contents."""
import struct
from dataclasses import dataclass

from analizator.artifacts.ntfs_meta import parse_boot
from analizator.artifacts.ntfs_record import SECTOR, NtfsError, StreamMapping, parse_record
from analizator.contracts.protocols import FileSystem
from analizator.native_core import kernel

_native_count = kernel("bad_clusters")

PATH = "/$BadClus:$Bad"
MFT_BADCLUS = 8


def is_badclus(path: str, fs_type: str) -> bool:
    return fs_type == "ntfs" and path.casefold() == PATH.casefold()


@dataclass(frozen=True, slots=True)
class BadClusters:
    logical_bytes: int
    cluster_bytes: int
    marked_clusters: int

    @property
    def marked_bytes(self) -> int:
        return self.marked_clusters * self.cluster_bytes


def _count(mapping: StreamMapping, clusters: int, coverage: int) -> int:
    """Count only self-mapped runs; a hole consumes virtual space, not disk space."""
    if mapping.first_vcn != 0 or mapping.last_vcn != coverage - 1:
        raise NtfsError("the bad-cluster map is incomplete")
    if _native_count and 0 <= clusters < 2**64 and 0 <= coverage < 2**64:
        result = _native_count(mapping.pairs, clusters, coverage)
        if result is not None:
            return result
    vcn = lcn = marked = pos = 0
    data = mapping.pairs
    while pos < len(data):
        header = data[pos]
        pos += 1
        if header == 0:
            if vcn != coverage:
                raise NtfsError("the bad-cluster map does not cover the volume")
            return marked
        len_size, delta_size = header & 15, header >> 4
        if not 1 <= len_size <= 8 or delta_size > 8 or pos + len_size + delta_size > len(data):
            raise NtfsError("invalid bad-cluster mapping pair")
        run = int.from_bytes(data[pos:pos + len_size], "little")
        pos += len_size
        if not 0 < run <= coverage - vcn:
            raise NtfsError("bad-cluster run outside the volume")
        if delta_size:
            lcn += int.from_bytes(data[pos:pos + delta_size], "little", signed=True)
            pos += delta_size
            if lcn != vcn or vcn + run > clusters:
                raise NtfsError("bad-cluster run does not map to its own in-volume offset")
            marked += run
        vcn += run
    raise NtfsError("missing bad-cluster mapping terminator")


def summarize_bad_clusters(fs: FileSystem) -> BadClusters:
    """Registry entries recorded by NTFS, not a surface test or an acquisition error count.

    Read only $Boot and the reserved $MFT base record. More complex mappings are
    unavailable, not zero. See Linux NTFS load_and_check_badclus() for the
    volume-wide coverage and self-mapping invariants.
    """
    if fs.fs_type != "ntfs":
        raise NtfsError("not an NTFS filesystem")
    boot = parse_boot(fs.read("/$Boot", 0, SECTOR))
    if (not boot.signature_ok or not SECTOR <= boot.record_size <= 65536
            or boot.record_size % SECTOR or not boot.total_sectors):
        raise NtfsError("invalid NTFS boot geometry")
    clusters = boot.total_sectors // boot.sectors_per_cluster
    if clusters <= 0:
        raise NtfsError("invalid NTFS cluster count")
    raw = fs.read("/$MFT", MFT_BADCLUS * boot.record_size, boot.record_size)
    if len(raw) != boot.record_size or struct.unpack_from("<H", raw, 6)[0] != len(raw) // SECTOR + 1:
        raise NtfsError("incomplete bad-cluster MFT record")
    record = parse_record(raw, mapping_for="$Bad")
    if (record.number != MFT_BADCLUS or not record.in_use or record.is_dir or record.base
            or not any(name.name == "$BadClus" for name in record.names)):
        raise NtfsError("unexpected bad-cluster MFT record")
    if 0x20 in record.attr_types:
        raise NtfsError("the bad-cluster map uses an unsupported attribute list")
    streams = [s for s in record.streams if s.name == "$Bad"]
    if len(streams) != 1 or (mapping := streams[0].mapping) is None:
        raise NtfsError("missing or inconsistent bad-cluster stream")
    logical = streams[0].size
    full = clusters * boot.cluster_size
    coverage = clusters
    if logical != full:
        # Windows can include the final partial cluster in the logical span. It can only be a hole.
        volume_bytes = boot.total_sectors * boot.bytes_per_sector
        if not (full < logical == volume_bytes < full + boot.cluster_size
                and mapping.allocated_bytes == full + boot.cluster_size):
            raise NtfsError("bad-cluster stream size does not match the volume")
        coverage += 1
    return BadClusters(logical, boot.cluster_size, _count(mapping, clusters, coverage))
