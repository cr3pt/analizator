"""Deterministic FAT16 input for full-scan comparisons. No host files or external tools."""
import hashlib
import struct
from dataclasses import dataclass


@dataclass(frozen=True)
class ExpectedFile:
    size: int
    sha256: str | None
    kind: str | None = None
    disposition: str = ""
    mismatch: str | None = None


def synthetic() -> tuple[bytes, dict[str, ExpectedFile]]:
    """384 allocated files across history batches and the small-file hash boundary."""
    # 8 MiB, one reserved sector, two FATs, 512 root entries, one sector per cluster.
    image = bytearray(16384 * 512)
    struct.pack_into("<3s8sHBHBHHBHHHII", image, 0, b"\xeb\x3c\x90", b"MSDOS5.0",
                     512, 1, 1, 2, 512, 16384, 0xf8, 64, 32, 16, 0, 0)
    struct.pack_into("<BBBI11s8s", image, 36, 0x80, 0, 0x29, 0x12345678, b"NO NAME    ", b"FAT16   ")
    image[510:512] = b"\x55\xaa"
    fat = bytearray(64 * 512)
    struct.pack_into("<HH", fat, 0, 0xfff8, 0xffff)
    root = 129 * 512
    cluster = 2
    expected = {}
    for i in range(384):
        stem = f"R{i:07d}"
        ext = "JPG" if i == 1 else "GIF"
        size = (511, 512, 513, 1023, 1024, 1025, 2048, 4097)[i % 8]
        # Signature fixture, not a renderable image.
        body = (b"GIF89a" + stem.encode()).ljust(size, b".")
        disposition = "good" if i % 8 == 0 else "bad" if i == 1 else ""
        expected[f"/{stem}.{ext}"] = ExpectedFile(
            size, hashlib.sha256(body).hexdigest(), "gif", disposition, mismatch="jpg" if i == 1 else None)
        entry = root + 32 * i
        image[entry:entry + 11] = (stem + ext).encode()
        image[entry + 11] = 0x20
        struct.pack_into("<HHI", image, entry + 24, 0x5821, cluster, size)
        start = (161 + cluster - 2) * 512
        image[start:start + size] = body
        end = cluster + (size + 511) // 512
        while cluster < end:
            link = cluster + 1 if cluster + 1 < end else 0xffff
            struct.pack_into("<H", fat, cluster * 2, link)
            cluster += 1
    image[512:root] = fat + fat
    return bytes(image), expected
