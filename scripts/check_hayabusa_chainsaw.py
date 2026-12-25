"""Compare pinned Hayabusa and Chainsaw on the same offline Security fixture."""
import argparse
import hashlib
import json
import re
import shutil
import subprocess
from collections import Counter
from collections.abc import Iterable
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import Any

import yaml

if __package__:
    from .check_sigma_differential import MAPPING_SHA, PROBES, RECORDS, SAMPLE_SHA, event_json, rule
else:
    from check_sigma_differential import MAPPING_SHA, PROBES, RECORDS, SAMPLE_SHA, event_json, rule

HAYABUSA_SHA = "02cfe6826c703eb7b8a82a54b6de7299933362bda38c8e99776c5a101da1b396"
CHAINSAW_SHA = "74c5f754f3cc34bdf90783d5d0dc3953c6e518e0a628aab6f97a6f02ac803d03"
ANSI = re.compile(r"\x1b\[[0-9;]*m")


def require_hash(path: Path, expected: str) -> None:
    with path.open("rb") as file:
        if hashlib.file_digest(file, "sha256").hexdigest() != expected:
            raise ValueError(f"Unexpected SHA-256: {path.name}")


def invoke(binary: Path, cwd: Path, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run([str(binary), *args], cwd=cwd, capture_output=True,
                          text=True, encoding="utf-8", timeout=30, check=False)


def hayabusa_hits(process: subprocess.CompletedProcess[str], output: Path, rule_id: str) -> Counter[int]:
    """Fail closed on unloaded rules, even if Hayabusa exits 0."""
    log = ANSI.sub("", process.stdout + "\n" + process.stderr)
    if (process.returncode or "[ERROR]" in log
            or not re.search(r"^Version: 4\.5\.2\s*$", log, re.M)
            or not re.search(r"^Total detection rules: 1\s*$", log, re.M)
            or not output.is_file()):
        raise ValueError(f"Hayabusa did not complete with exactly one rule: {log.strip()}")
    return count_hits(((row["RuleID"], row["RecordID"]) for row in event_json(output.read_text("utf-8"))),
                      rule_id)


def count_hits(hits: Iterable[tuple[str, int]], rule_id: str) -> Counter[int]:
    counts: Counter[int] = Counter()
    for hit_id, record_id in hits:
        if hit_id != rule_id or type(record_id) is not int or record_id not in RECORDS:
            raise ValueError("Unexpected rule UUID or EVTX record ID")
        counts[record_id] += 1
    return counts


def probes() -> list[tuple[str, dict[str, Any], tuple[int, ...]]]:
    entries = []
    for index, (name, service, field, value, expected) in enumerate(PROBES):
        # Filename-based engine/channel selection is not part of this comparison.
        # Both tools receive the same explicit predicate on the record channel.
        if service != "security":
            continue
        doc = rule(index, name, service, field, value)
        doc["date"] = "2026/12/25"  # mandatory in Hayabusa's rule validator
        doc["detection"]["select"]["Channel"] = "Security"
        entries.append((name, doc, expected))
    control = rule(9, "coverage", "security", "LogonType", 5)
    control["date"] = "2026/12/25"
    control["detection"]["select"] = {"Channel": "Security", "EventID": [4624, 4672, 5058, 5059, 5061]}
    negative = rule(8, "wrong_channel", "security", "LogonType", 5)
    negative["date"] = control["date"]
    negative["detection"]["select"]["Channel"] = "System"
    return [("coverage", control, tuple(sorted(RECORDS))), *entries, ("wrong_channel", negative, ())]


def compare(sample: Path, chainsaw: Path, mapping: Path, hayabusa: Path) -> dict[str, Any]:
    sample, chainsaw, mapping, hayabusa = (p.resolve(strict=True) for p in (sample, chainsaw, mapping, hayabusa))
    for path, digest in ((sample, SAMPLE_SHA), (mapping, MAPPING_SHA), (chainsaw, CHAINSAW_SHA),
                         (hayabusa, HAYABUSA_SHA)):
        require_hash(path, digest)
    findings = []
    with TemporaryDirectory(prefix="analizator-engine-parity-") as directory:
        root = Path(directory)
        # Keep engine output/logs outside the sources and evidence. Use the config
        # shipped with the verified distribution, never its default rule pack.
        shutil.copytree(hayabusa.parent / "config", root / "config")
        shutil.copytree(hayabusa.parent / "rules" / "config", root / "rules" / "config")
        evidence = root / "Security.evtx"
        shutil.copyfile(sample, evidence)
        for index, (name, doc, expected_ids) in enumerate(probes()):
            rule_path = root / f"probe-{index}.yml"
            output = root / f"response-{index}.jsonl"
            rule_path.write_text(yaml.safe_dump(doc, sort_keys=False), encoding="utf-8")
            rule_sha = hashlib.sha256(rule_path.read_bytes()).hexdigest()
            cs = invoke(chainsaw, root, "hunt", "-q", "-s", str(rule_path), "-m", str(mapping),
                        str(evidence), "--jsonl")
            if cs.returncode or cs.stderr.strip():
                raise ValueError(f"Chainsaw could not run {name}: {(cs.stderr or cs.stdout).strip()}")
            chainsaw_ids = count_hits(
                ((row["id"], row["document"]["data"]["Event"]["System"]["EventRecordID"])
                 for row in event_json(cs.stdout)), doc["id"])
            hb = invoke(hayabusa, root, "dfir-timeline", "-f", str(evidence), "-w", "-a",
                        "-r", str(rule_path), "-p", "standard", "-q", "-K", "--no-summary",
                        "-t", "jsonl", "-o", str(output))
            hayabusa_ids = hayabusa_hits(hb, output, doc["id"])
            expected = Counter(expected_ids)
            if name == "coverage" and (chainsaw_ids != expected or hayabusa_ids != expected):
                raise ValueError("Coverage control failed: both engines must see all ten records")
            findings.append({
                "probe": name, "rule_id": doc["id"], "rule_sha256": rule_sha,
                "chainsaw": sorted(chainsaw_ids.elements()), "hayabusa": sorted(hayabusa_ids.elements()),
                "expected": list(expected_ids), "agreement": chainsaw_ids == hayabusa_ids == expected,
            })
    return {"sample_sha256": SAMPLE_SHA, "mapping_sha256": MAPPING_SHA,
            "chainsaw": "2.18.1", "hayabusa": "4.5.2", "findings": findings}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sample", type=Path)
    parser.add_argument("chainsaw", type=Path)
    parser.add_argument("mapping", type=Path)
    parser.add_argument("hayabusa", type=Path, help="binary inside the verified Linux x64 GNU distribution")
    args = parser.parse_args()
    report = compare(args.sample, args.chainsaw, args.mapping, args.hayabusa)
    print(json.dumps(report, indent=2))
    return int(any(not item["agreement"] for item in report["findings"]))


if __name__ == "__main__":
    raise SystemExit(main())
