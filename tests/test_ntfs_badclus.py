import gzip
import struct
from pathlib import Path

import pytest

from analizator.artifacts.ntfs_badclus import PATH, summarize_bad_clusters
from analizator.artifacts.ntfs_record import NtfsError
from analizator.contracts.types import ImageInfo, Partition
from analizator.preview.run import run_preview
from analizator.preview.validate import Collector
from tests.ntfs_build import attr, boot_sector, fn, nonresident, record


@pytest.fixture
def simulated():
    class FS:
        fs_type = "ntfs"

        def __init__(self) -> None:
            self.attrs = [attr(0x30, fn("$BadClus", 5, (0, 0, 0, 0)))]
            self._boot = boot_sector(total=800)
            self.calls = []

        def mapping(self, pairs: bytes, last_vcn: int = 99, total: int = 800) -> None:
            self._boot = boot_sector(total=total)
            data = bytearray(nonresident(0x80, total * 512, "$Bad"))
            struct.pack_into("<Q", data, 24, last_vcn)
            struct.pack_into("<Q", data, 40, (last_vcn + 1) * 4096)
            data[72:] = pairs.ljust((len(pairs) + 7) & ~7, b"\0")
            struct.pack_into("<I", data, 4, len(data))
            self.attrs.append(bytes(data))

        def read(self, path, offset, size):
            self.calls.append((path, offset, size))
            if path == "/$Boot":
                return self._boot
            assert (path, offset, size) == ("/$MFT", 8192, 1024)
            return record(8, self.attrs)

    return FS()


def test_allocated_extents_are_counted_not_the_stream_logical_size(simulated):
    # Holes: 0–7, 10–19, 22–99. Two non-sparse offsets are 8 and 20.
    simulated.mapping(bytes.fromhex("0108110208010a11020c014e00"))
    result = summarize_bad_clusters(simulated)
    assert (result.logical_bytes, result.marked_clusters, result.marked_bytes) == (409600, 4, 16384)
    assert simulated.calls == [("/$Boot", 0, 512), ("/$MFT", 8192, 1024)]


@pytest.mark.parametrize("pairs", ("013200", "0110110301015100", "086400", "00", "01650100"))
def test_incomplete_or_inconsistent_maps_are_unknown_not_zero(simulated, pairs):
    simulated.mapping(bytes.fromhex(pairs))
    with pytest.raises(NtfsError):
        summarize_bad_clusters(simulated)


def test_partial_cluster_may_be_covered_only_by_a_hole(simulated):
    simulated.mapping(bytes.fromhex("016500"), last_vcn=100, total=801)
    assert summarize_bad_clusters(simulated).logical_bytes == 801 * 512
    assert summarize_bad_clusters(simulated).marked_clusters == 0


def test_partial_cluster_must_not_be_marked(simulated):
    simulated.mapping(bytes.fromhex("016411016400"), last_vcn=100, total=801)
    with pytest.raises(NtfsError, match="in-volume"):
        summarize_bad_clusters(simulated)


def test_preview_does_not_read_logical_stream_and_no_health_claim(simulated):
    simulated.mapping(bytes.fromhex("016400"))
    collector = Collector()
    run_preview(simulated, PATH, "auto", 0, 4096, collector.add)
    result = collector.result()
    properties = dict(result.blocks[0]["items"])
    assert properties["Logical stream size (bytes)"] == 409600
    assert properties["Clusters marked bad in NTFS"] == 0
    assert "not a media health test" in result.blocks[1]["text"]
    assert simulated.calls == [("/$Boot", 0, 512), ("/$MFT", 8192, 1024)]


def test_preview_unreadable_map_returns_explicit_status(simulated):
    collector = Collector()
    run_preview(simulated, PATH, "auto", 0, 4096, collector.add)
    result = collector.result()
    properties = dict(result.blocks[0]["items"])
    assert properties["Status"] == "Bad-cluster map unavailable"
    assert "Clusters marked bad in NTFS" not in properties


def test_real_ntfs_with_fully_sparse_badclus():
    pytest.importorskip("pytsk3")
    from analizator.fs.tsk import TskFileSystem

    class Image:
        data = gzip.decompress((Path(__file__).with_name("data") / "ntfs.raw.gz").read_bytes())

        def info(self):
            return ImageInfo("generated-ntfs.dd", len(self.data), "raw")

        def read_at(self, offset, size):
            return self.data[offset:offset + size]

    image = Image()
    fs = TskFileSystem(image, Partition(0, 0, image.info().size, "raw", "raw"))
    assert fs.stat(PATH).size > 4_000_000
    result = summarize_bad_clusters(fs)
    assert result.logical_bytes == fs.stat(PATH).size
    assert result.marked_clusters == 0
