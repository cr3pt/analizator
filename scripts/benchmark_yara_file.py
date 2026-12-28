"""Measure Linux process time/RSS while scanning one generated 64 MiB input with YARA-X."""
import argparse
import hashlib
import json
import os
import resource
import sys
import time
from dataclasses import asdict
from importlib.metadata import version
from pathlib import Path
from tempfile import TemporaryDirectory

from analizator.contracts.types import FileEntry
from analizator.detect.hashlist import CHUNK
from analizator.plugins.standard.yara_scan import MAX_SIZE, Coverage, compile_rules, scan_yara

MARKER = b"dfir-synthetic-marker"
OFFSETS = (CHUNK - 2, MAX_SIZE - len(MARKER))
RULE = '''
rule disk_scope {
    strings: $text = "dfir-synthetic-marker"
    condition: #text == 2 and @text[2] == filesize - 21
}
'''


class Fixture:
    def __init__(self, fd: int) -> None:
        self.fd = fd

    def read(self, _path: str, offset: int, size: int) -> bytes:
        return os.pread(self.fd, size, offset)


def benchmark() -> dict:
    with TemporaryDirectory(prefix="analizator-yara-bench-") as directory:
        root = Path(directory)
        rule = root / "probe.yar"
        rule.write_text(RULE, encoding="utf-8")
        sample = root / "input.bin"
        with sample.open("wb") as file:
            file.truncate(MAX_SIZE)
            for offset in OFFSETS:
                file.seek(offset)
                file.write(MARKER)
        rules, _, _ = compile_rules(str(rule))
        coverage = Coverage()
        errors: list[str] = []
        with sample.open("rb") as file:
            start = time.perf_counter()
            artifacts = list(scan_yara(Fixture(file.fileno()), [FileEntry("/input.bin", 1, "file", MAX_SIZE)],
                                       rules, errors, coverage=coverage))
            seconds = time.perf_counter() - start
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if errors or len(artifacts) != 1 or coverage.bytes_scanned != MAX_SIZE:
            raise ValueError(f"Unexpected hits, scope or errors: {len(artifacts)}, {coverage}, {errors}")
        if [m["offset"] for m in artifacts[0].data["matches"]] != list(OFFSETS):
            raise ValueError("Unexpected match offsets")
        result = {"hits": [asdict(hit) for hit in artifacts], "coverage": coverage.summary(), "errors": errors}
        digest = hashlib.sha256(json.dumps(result, sort_keys=True).encode()).hexdigest()
        return {"yara_x": version("yara-x"), "python": sys.version.split()[0], "seconds": seconds,
                "peak_rss_kib": peak, "result_sha256": digest, **result}


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.parse_args()
    if sys.platform != "linux":
        parser.error("Linux is required for these peak RSS units")
    print(json.dumps(benchmark(), sort_keys=True))


if __name__ == "__main__":
    main()
