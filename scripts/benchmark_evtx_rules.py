"""Replay the bundled Security fixture as a bounded-memory, time-ordered stream."""
import argparse
import gzip
import hashlib
import json
import time
from collections import Counter
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import load


def fixture() -> list[dict[str, Any]]:
    path = Path(__file__).resolve().parents[1] / "tests" / "data" / "evtx" / "security.evtx.gz"
    data = gzip.decompress(path.read_bytes())
    errors: list[str] = []
    events = list(iter_file(lambda off, n: data[off:off + n], len(data), errors, path.name))
    if errors or not events or any(e["time_ns"] is None for e in events):
        raise ValueError(f"Invalid test fixture: {errors}")
    return sorted(events, key=lambda e: e["time_ns"])


def replay(events: list[dict[str, Any]], size: int) -> Iterator[dict[str, Any]]:
    span = events[-1]["time_ns"] - events[0]["time_ns"] + 1_000_000_000
    for i in range(size):
        cycle, index = divmod(i, len(events))
        event = events[index]
        yield {"id": i + 1, "source_path": "Security.evtx", "timestamp_ns": event["time_ns"] + cycle * span,
               "data": event}


def benchmark(root: str, size: int) -> dict[str, Any]:
    pack = load(root)
    if not pack.counts:
        raise ValueError("No rules loaded")
    events = fixture()
    digest = hashlib.sha256()
    hits: Counter[str] = Counter()
    start = time.perf_counter()
    for hit in pack.match(replay(events, size)):
        hits[str(hit.data["engine"])] += 1
        digest.update(json.dumps([hit.timestamp_ns, hit.data], sort_keys=True).encode())
        digest.update(b"\n")
    elapsed = time.perf_counter() - start
    return {"events": size, "fixture_events": len(events), "seconds": round(elapsed, 3),
            "events_per_second": round(size / elapsed), "hits": dict(hits), "rules": dict(pack.counts),
            "skipped": len(pack.skipped), "incomplete": dict(pack.incomplete), "sha256": digest.hexdigest()}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", nargs="?", default="builtin")
    parser.add_argument("--events", type=int, default=1_000_000)
    args = parser.parse_args()
    if args.events < 1:
        parser.error("Expected a positive event count")
    result = benchmark(args.rules, args.events)
    print(json.dumps(result, indent=2))
    return int(bool(result["skipped"] or result["incomplete"]))


if __name__ == "__main__":
    raise SystemExit(main())
