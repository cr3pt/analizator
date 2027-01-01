"""Single-pass streaming hashing: MD5, SHA-1, SHA-256 (SPEC 6)."""
import hashlib
import time
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass
from typing import TYPE_CHECKING

from analizator.native_core import kernel

if TYPE_CHECKING:
    from analizator.contracts.protocols import ImageSource

CHUNK = 1 << 20


LOGICAL_MEDIA = "logical_media"  # decoded disk/image bytes, not its container encoding
CONTAINER_FILE = "container_file"
PHYSICAL_SEGMENTS = "physical_segments"
OUTPUT_FILE = "output_file"
MEMORY_FILE = "memory_file"


@dataclass(frozen=True, slots=True)
class Digests:
    size: int
    md5: str
    sha1: str
    sha256: str


def _platform_hashes(chunks: Iterable[bytes]) -> Digests:
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    size = 0
    for chunk in chunks:
        md5.update(chunk)
        sha1.update(chunk)
        sha256.update(chunk)
        size += len(chunk)
    return Digests(size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest())


_native_hashes = kernel("file_hashes")
if _native_hashes:
    try:
        _platform_hashes(())  # Honor algorithm restrictions on this host.
    except ValueError:
        _native_hashes = None


def hash_chunks(chunks: Iterable[bytes]) -> Digests:
    if _native_hashes is not None:
        return Digests(*_native_hashes(chunk if type(chunk) is bytes else bytes(chunk) for chunk in chunks))
    return _platform_hashes(chunks)


MAX_UPDATES = 10_000


def hash_image(src: ImageSource, chunk: int = CHUNK, *, progress: Callable[[int], None] | None = None) -> Digests:
    total = src.info().size

    def gen() -> Iterator[bytes]:
        offset = 0
        bucket = -1
        last = float("-inf")
        while offset < total:
            data = src.read_at(offset, min(chunk, total - offset))
            if not data:
                raise OSError(f"short read at offset {offset}")
            offset += len(data)
            yield data
            if progress is not None:
                # A bounded number of notifications even for very large media.
                current = offset * MAX_UPDATES // total
                now = time.monotonic()
                if offset == total or (current > bucket and now - last >= 0.5):
                    progress(offset)
                    last, bucket = now, current

    return hash_chunks(gen())
