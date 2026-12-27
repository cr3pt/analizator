"""Export a raw Linux ARM64 Image for VZLinuxBootLoader."""
import gzip
import shutil
import sys
from pathlib import Path

ARM64_MAGIC = b"ARM\x64"


def unpack(source: Path, destination: Path):
    with source.open("rb") as stream:
        compressed = stream.read(2) == b"\x1f\x8b"
        stream.seek(0)
        decode = gzip.GzipFile(fileobj=stream) if compressed else stream
        with decode as kernel:
            header = kernel.read(64)
            if header[56:60] != ARM64_MAGIC:
                raise ValueError("the Debian kernel is not a raw or gzip-compressed ARM64 Image")
            with destination.open("xb") as out:
                out.write(header)
                shutil.copyfileobj(kernel, out, length=1 << 20)


if __name__ == "__main__":
    unpack(Path(sys.argv[1]), Path(sys.argv[2]))
