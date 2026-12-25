"""Offline comparison of native Sigma with Chainsaw v2.18.1 on its benign public Security EVTX."""
import argparse
import hashlib
import json
import subprocess
from collections import Counter
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import yaml

from analizator.artifacts.evtx_file import iter_file
from analizator.detect.evtx_rules import load
from analizator.detect.sigma_windows import sigma_source_text, to_fields

SAMPLE_SHA = "f6a166616d7463c29ff49210bb9323a948a9f109102ba0ab8f1bbca992390d4c"
MAPPING_SHA = "7a8d08a56665520d9db22fa5399079571ba32f640e4ddbd61a824168b5061b71"
LOGONS = (31794, 31799)
RECORDS = set(range(31791, 31801))
# (label, Sigma service, extra field/value, expected record IDs)
PROBES = (
    ("routine", "security", "LogonType", 5, LOGONS),
    ("nonmatching", "security", "LogonType", 10, ()),
    ("missing_field", "security", "NewProcessName", "routine.exe", ()),
    ("profile_control", "sysmon", "LogonType", 5, ()),
    ("trimmed_literal", "security", "LogonProcessName", "Advapi", ()),
    ("padded_literal", "security", "LogonProcessName", "Advapi  ", LOGONS),
)


def run(binary: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(binary), *args], capture_output=True,
                          text=True, encoding="utf-8", timeout=30, check=False)


def event_json(stdout: str) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stdout.splitlines() if line.strip()]


def rule(index: int, name: str, service: str, field: str, value: str | int) -> dict[str, Any]:
    return {
        "title": f"DFIR31 benign {name}",
        "id": f"617c659e-1591-4813-ab55-ac253d97dd3{index}",
        "status": "test", "description": "Routine logon test on offline fixture",
        "author": "Analizator",
        "logsource": {"product": "windows", "service": service},
        "detection": {"select": {"EventID": 4624, "TargetUserName": "SYSTEM", field: value},
                      "condition": "select"},
        "level": "informational",
    }


def categorize(
    name: str, ours: Counter[int], theirs: Counter[int], expected: Counter[int],
    missing: dict[str, list[int]], process_names: dict[str, list[str | None]],
) -> str:
    if name == "profile_control" and (ours != expected or theirs != expected):
        return "profile"
    if name == "missing_field" and any(ids != list(LOGONS) for ids in missing.values()):
        return "data_projection"
    if (name in {"trimmed_literal", "padded_literal"} and ours != theirs
            and process_names["native"] != process_names["reference"]):
        return "data_projection"
    if ours != expected or theirs != expected:
        return "match"
    return "agreement"


def compare(sample: Path, binary: Path, mapping: Path) -> dict[str, Any]:
    sample, binary, mapping = (p.resolve(strict=True) for p in (sample, binary, mapping))
    if hashlib.sha256(mapping.read_bytes()).hexdigest() != MAPPING_SHA:
        raise ValueError("Expected the pinned Chainsaw v2.18.1 mapping")
    version = run(binary, "--version")
    if version.returncode or version.stdout.strip() != "chainsaw 2.18.1":
        raise ValueError(f"Expected Chainsaw 2.18.1; got {version.stdout.strip()!r}")
    data = sample.read_bytes()
    if hashlib.sha256(data).hexdigest() != SAMPLE_SHA:
        raise ValueError("Expected the pinned Chainsaw security_sample.evtx")
    errors: list[str] = []
    events = list(iter_file(lambda off, n: data[off:off + n], len(data), errors, str(sample)))
    native_rows = [{"id": i, "data": event, "timestamp_ns": event["time_ns"], "source_path": str(sample)}
                   for i, event in enumerate(events, 1)]
    native_records = {e["record_id"]: e for e in events}
    search = run(binary, "search", "-q", "-e", ".*", str(sample), "--jsonl")
    if search.returncode:
        raise ValueError(f"Reference decoder failed: {search.stderr.strip()}")
    decoded = event_json(search.stdout)
    ref_records = {row["Event"]["System"]["EventRecordID"]: row["Event"] for row in decoded}
    if errors or len(decoded) != 10 or len(events) != 10 or set(native_records) != RECORDS or set(ref_records) != RECORDS:
        raise ValueError(f"Record/parser check failed: native={len(events)}, reference={len(decoded)}, {errors}")
    missing = {
        "native": [r for r in LOGONS if "NewProcessName" not in to_fields(sigma_source_text(native_records[r]))[2]],
        "reference": [r for r in LOGONS if "NewProcessName" not in ref_records[r].get("EventData", {})],
    }
    process_names = {
        "native": [to_fields(sigma_source_text(native_records[r]))[2].get("LogonProcessName") for r in LOGONS],
        "reference": [ref_records[r].get("EventData", {}).get("LogonProcessName") for r in LOGONS],
    }
    findings = []
    with TemporaryDirectory(prefix="analizator-sigma-") as directory:
        path = Path(directory) / "probe.yml"
        for index, (name, service, field, value, expected_ids) in enumerate(PROBES):
            doc = rule(index, name, service, field, value)
            path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            native = load(str(path))
            ref = run(binary, "hunt", "-q", "-s", str(path), "-m", str(mapping), str(sample), "--jsonl")
            if native.counts["hayabusa_sigma"] != 1 or native.skipped or ref.returncode:
                findings.append({"probe": name, "category": "rule_parser_or_load",
                                 "native": dict(native.counts), "skipped": native.skipped,
                                 "reference": (ref.stderr or ref.stdout).strip()})
                continue
            hits = event_json(ref.stdout)
            if any(row["id"] != doc["id"] for row in hits):
                raise ValueError("Reference output contains unexpected rule ID")
            ours = Counter(a.data["record_id"] for a in native.match(native_rows))
            theirs = Counter(row["document"]["data"]["Event"]["System"]["EventRecordID"] for row in hits)
            expected = Counter(expected_ids)
            category = categorize(name, ours, theirs, expected, missing, process_names)
            findings.append({"probe": name, "category": category, "native": sorted(ours.elements()),
                             "reference": sorted(theirs.elements()), "expected": list(expected_ids)})
    return {"events": len(events), "ref_version": version.stdout.strip(),
            "mapping_sha256": hashlib.sha256(mapping.read_bytes()).hexdigest(),
            "missing_field_in": missing, "logon_process_name": process_names, "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("chainsaw", type=Path, help="trusted local v2.18.1 binary")
    parser.add_argument("mapping", type=Path, help="v2.18.1 mappings/sigma-event-logs-all.yml")
    args = parser.parse_args()
    report = compare(args.sample, args.chainsaw, args.mapping)
    print(json.dumps(report, indent=2))
    return int(any(f["category"] != "agreement" for f in report["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())
