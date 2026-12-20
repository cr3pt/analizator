"""Re-run upstream Tau rule examples from a local checkout without copying them into this repository."""
import argparse
import json
from pathlib import Path
from typing import Any

import yaml

from analizator.detect.chainsaw_rules import compile_tau
from analizator.detect.evtx_rules import load
from analizator.detect.sigma_rule import Unsupported

INVALID = {"cast_int_nested", "cast_str_nested", "identifier_missing", "match_all_invalid", "match_of_invalid"}


def check(directory: Path) -> dict[str, Any]:
    counts = {"valid": 0, "invalid": 0, "positive": 0, "negative": 0}
    errors: list[str] = []
    for path in sorted(directory.glob("*.yml")):
        try:
            doc = yaml.safe_load(path.read_text(encoding="utf-8-sig"))
            match = compile_tau(doc["detection"])
            if path.stem in INVALID:
                errors.append(f"{path.name}: accepted invalid rule")
                continue
            counts["valid"] += 1
            for key, expected in (("positive", True), ("negative", False)):
                for index, event in enumerate(doc["true_" + key + "s"]):
                    if match(event) is expected:
                        counts[key] += 1
                    else:
                        errors.append(f"{path.name}: {key} #{index + 1}")
        except Unsupported as exc:
            if path.stem in INVALID:
                counts["invalid"] += 1
            else:
                errors.append(f"{path.name}: {exc}")
        except (OSError, ValueError, TypeError, KeyError, yaml.YAMLError) as exc:
            errors.append(f"{path.name}: {exc}")
    if not counts["valid"]:
        errors.append("No valid Tau examples found")
    return {**counts, "errors": errors}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("examples", type=Path, help="tau-engine/tests/rules")
    parser.add_argument("evtx", type=Path, help="chainsaw/rules/evtx")
    args = parser.parse_args()
    result = check(args.examples)
    pack = load(str(args.evtx))
    result.update(chainsaw=pack.counts["chainsaw"], skipped=pack.skipped)
    print(json.dumps(result, indent=2))
    return int(bool(result["errors"] or pack.skipped or not pack.counts["chainsaw"]))


if __name__ == "__main__":
    raise SystemExit(main())
