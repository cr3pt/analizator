"""Generate deterministic, benign file data and a larger NTFS fixture (no mounts or devices)."""
import argparse
import gzip
import hashlib
import random
import subprocess
from collections.abc import Iterator
from pathlib import Path

VOLUME_BYTES = 160 << 20
SMALL_FILES = 384
LARGE_FILES = 48
LARGE_FILE_BYTES = 2 << 20


def samples() -> Iterator[tuple[str, bytes]]:
    for index in range(SMALL_FILES + LARGE_FILES):
        size = 1024 + (index * 239 % 8192) if index < SMALL_FILES else LARGE_FILE_BYTES
        yield f"/bench-{index:04d}.bin", random.Random(20261225 + index).randbytes(size)


def expected_digests() -> dict[str, str]:
    return {path: hashlib.sha256(data).hexdigest() for path, data in samples()}


def build(output: Path) -> None:
    output.mkdir()
    raw, input_file = output / "ntfs.raw", output / "input.bin"
    with raw.open("xb") as disk:
        disk.truncate(VOLUME_BYTES)
    subprocess.run(["mkntfs", "-q", "-F", "-f", "-c", "4096", str(raw)], check=True)
    for name, data in samples():
        input_file.write_bytes(data)
        subprocess.run(["ntfscp", "-f", str(raw), str(input_file), name], check=True)
    sample = Path(__file__).resolve().parents[1] / "tests/data/evtx/security.evtx.gz"
    input_file.write_bytes(gzip.decompress(sample.read_bytes()))
    subprocess.run(["ntfscp", "-f", str(raw), str(input_file), "/Security.evtx"], check=True)
    input_file.unlink()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    build(parser.parse_args().output)
