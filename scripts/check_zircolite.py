"""Check indexed vs exhaustive native matching on the project's public Security fixture."""
import argparse
import gzip
import json
import time
from collections import Counter
from pathlib import Path
from typing import Any

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import load


def check(root: Path) -> dict[str, Any]:
    pack = load(str(root))
    if not pack.counts["zircolite"] or set(pack.counts) != {"zircolite"}:
        raise ValueError("Select a directory or file containing only Zircolite rules")
    sample = Path(__file__).resolve().parents[1] / "tests" / "data" / "evtx" / "security.evtx.gz"
    data = gzip.decompress(sample.read_bytes())
    errors: list[str] = []
    events = iter_file(lambda start, n: data[start:start + n], len(data), errors, sample.name)
    rows = [{"id": idx, "source_path": sample.name, "data": event, "timestamp_ns": event["time_ns"]}
            for idx, event in enumerate(events, 1)]
    if errors or not rows:
        raise ValueError(f"Invalid test log: {errors}")
    reasons = Counter(pack.skipped.values())
    result: dict[str, Any] = {"rules": pack.counts["zircolite"], "plans": len(pack.pipelines),
                              "duplicates": reasons.pop("duplicate rule", 0), "skipped": dict(reasons),
                              "events": len(rows)}

    def run(name: str) -> Counter[str]:
        start = time.perf_counter()
        keys = Counter(json.dumps(hit.data, sort_keys=True) for hit in pack.match(rows))
        result[name] = {"seconds": round(time.perf_counter() - start, 3), "hits": keys.total()}
        return keys

    indexed = run("indexed")
    unique = {entry.digest: entry for group in pack.indexed.values() for entry in group}
    pack.general.extend(unique.values())
    pack.indexed.clear()
    full = run("exhaustive")
    result.update(missing=(full - indexed).total(), extra=(indexed - full).total(),
                  incomplete=dict(pack.incomplete))
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path, help="Local Zircolite JSON rules or directory")
    result = check(parser.parse_args().rules)
    print(json.dumps(result, indent=2))
    return int(any(result[k] for k in ("missing", "extra", "skipped", "incomplete")))


if __name__ == "__main__":
    raise SystemExit(main())
