"""Compare the native Tau rule projection with Chainsaw on the pinned public Security EVTX."""
import argparse
import json
from pathlib import Path
from tempfile import TemporaryDirectory

import yaml

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import load

if __package__:
    from .check_hayabusa_chainsaw import CHAINSAW_SHA, count_hits, invoke, require_hash
    from .check_sigma_differential import LOGONS, RECORDS, SAMPLE_SHA, event_json
else:
    from check_hayabusa_chainsaw import CHAINSAW_SHA, count_hits, invoke, require_hash
    from check_sigma_differential import LOGONS, RECORDS, SAMPLE_SHA, event_json


def build_rule(probe: str, selection: dict) -> dict:
    return {"name": probe, "kind": "evtx", "group": "Offline parity",
            "authors": ["Analizator"], "description": "Routine logon optional attribute control",
            "level": "info", "status": "stable", "timestamp": "Event.System.TimeCreated_attributes.SystemTime",
            "fields": [{"name": "Record", "to": "Event.System.EventRecordID"}],
            "filter": {"condition": "selection", "selection": {"Event.System.EventID": 4624, **selection}}}


def compare(sample: Path, binary: Path) -> list[dict]:
    sample, binary = sample.resolve(strict=True), binary.resolve(strict=True)
    require_hash(sample, SAMPLE_SHA)
    require_hash(binary, CHAINSAW_SHA)
    errors: list[str] = []
    data = sample.read_bytes()
    events = list(iter_file(lambda off, n: data[off:off + n], len(data), errors, str(sample)))
    if errors or len(events) != len(RECORDS) or {e["record_id"] for e in events} != RECORDS:
        raise ValueError(f"Local parser did not read all ten records: {errors}")
    rows = [{"id": i, "timestamp_ns": event["time_ns"], "source_path": str(sample), "data": event}
            for i, event in enumerate(events, 1)]
    report = []
    with TemporaryDirectory(prefix="analizator-tau-optional-") as directory:
        root = Path(directory)
        for probe, selection, expected in (
            ("Routine", {}, LOGONS),
            ("Empty optional user ID", {"Event.System.Security_attributes.UserID": ""}, ()),
        ):
            rule = root / "probe.yml"
            rule.write_text(yaml.safe_dump(build_rule(probe, selection)), encoding="utf-8")
            pack = load(str(rule))
            cs = invoke(binary, root, "hunt", str(rule), str(sample), "--jsonl")
            if cs.returncode or "Loaded 1 detection rules" not in cs.stderr or pack.counts["chainsaw"] != 1:
                raise ValueError(f"One Tau rule must load in each engine: {cs.stderr}, {pack.skipped}")
            hits = event_json(cs.stdout)
            reference = sorted(count_hits(
                ((row["name"], row["document"]["data"]["Event"]["System"]["EventRecordID"]) for row in hits),
                probe).elements())
            local = sorted(a.data["record_id"] for a in pack.match(rows))
            report.append({"probe": probe, "reference": reference, "local": local, "expected": list(expected)})
    return report


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("chainsaw", type=Path)
    args = parser.parse_args()
    report = compare(args.sample, args.chainsaw)
    print(json.dumps(report, indent=2))
    return int(any(r["local"] != r["expected"] or r["reference"] != r["expected"] for r in report))


if __name__ == "__main__":
    raise SystemExit(main())
