"""Compare the public Chainsaw tests/evtx example with the native scanner."""
import argparse
import datetime
import json
import re
import subprocess
from collections import Counter
from pathlib import Path
from typing import Any

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.chainsaw_rules import field_name, tau_fields
from analizator.detect.evtx_rules import load
from analizator.detect.sigma_windows import to_fields


def table(text: str) -> Counter[tuple[str, ...]]:
    rows: Counter[tuple[str, ...]] = Counter()
    for line in re.sub(r"\x1b\[[0-9;]*m", "", text).splitlines():
        if line.startswith("│"):
            cells = tuple(v.strip().lstrip("‣ ").strip() for v in line.split("│")[1:-1])
            if cells and cells[0] != "timestamp":
                rows[cells] += 1
    if not rows:
        raise ValueError("No reference hunt rows")
    return rows


def compare(folder: Path, binary: Path | None = None) -> dict[str, Any]:
    sample = folder / "security_sample.evtx"
    rule = folder / "rule-any-logon.yml"
    expected = table((folder / "clo_hunt_r_any_logon.txt").read_text(encoding="utf-8"))
    lines = (folder / "clo_search_q_jsonl_simple_string.txt").read_text(encoding="utf-8").splitlines()
    reference = [json.loads(line)["Event"] for line in lines if line.strip()]
    if not reference:
        raise ValueError("Empty event reference")
    errors: list[str] = []
    if binary:
        result = subprocess.run([str(binary.resolve(strict=True)), "hunt", str(sample), "-r", str(rule)],
                                capture_output=True, text=True, encoding="utf-8", check=True, timeout=60)
        if table(result.stdout) != expected:
            errors.append("Chainsaw output differs from checkout")
    pack = load(str(rule))
    if pack.skipped or pack.counts["chainsaw"] != 1:
        raise ValueError(f"Expected a single Chainsaw rule: {pack.skipped}")
    data = sample.read_bytes()
    events = list(iter_file(lambda off, n: data[off:off + n], len(data), errors, str(sample)))
    rows = [{"id": i, "data": event, "timestamp_ns": event["time_ns"], "source_path": str(sample)}
            for i, event in enumerate(events)]
    actual: Counter[tuple[str, ...]] = Counter()
    for hit in pack.match(rows):
        if hit.timestamp_ns is None:
            raise ValueError("Missing hit timestamp")
        stamp = datetime.datetime.fromtimestamp(hit.timestamp_ns // 10**9, datetime.UTC)
        values = hit.data["display_fields"]
        if not isinstance(values, dict):
            raise ValueError("Invalid display fields")
        actual[(stamp.strftime("%Y-%m-%d %H:%M:%S"), hit.data["title"], *map(str, values.values()))] += 1
    if actual != expected:
        errors.append(f"hunt mismatch: {sum((expected-actual).values())} missing, {sum((actual-expected).values())} extra")
    checked = 0
    for event in reference:
        rid = event["System"]["EventRecordID"]
        records = [r for r in events if r["record_id"] == rid]
        if len(records) != 1:
            errors.append(f"record {rid}: expected one occurrence")
            continue
        d = records[0]
        fields = dict(to_fields(d)[2], EventRecordID=rid, Level=d["level_id"])
        view = tau_fields(d, fields)
        for group, items in event.items():
            for key, raw in items.items():
                values = raw.items() if isinstance(raw, dict) else [("", raw)]
                for attr, value in values:
                    path = f"Event.{group}.{key}" + (f".{attr}" if attr else "")
                    if path == "Event.System.Security" and value is None:
                        if d.get("user_sid"):
                            errors.append(f"record {rid}: unexpected Security SID")
                    elif view.get(field_name(path)) != value:
                        errors.append(f"record {rid}: {path}")
                    checked += 1
    return {"events": len(events), "hits": sum(actual.values()), "fields_checked": checked,
            "live_chainsaw": binary is not None, "errors": errors}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("fixture", type=Path, help="Chainsaw tests/evtx directory")
    parser.add_argument("--chainsaw", type=Path, help="optional trusted local executable")
    args = parser.parse_args()
    report = compare(args.fixture.resolve(), args.chainsaw)
    print(json.dumps(report, indent=2))
    return int(bool(report["errors"]))


if __name__ == "__main__":
    raise SystemExit(main())
