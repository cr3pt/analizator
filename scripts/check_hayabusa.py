"""Measure rule loading and example coverage, without assuming examples must trigger."""
import argparse
import json
from collections import Counter
from pathlib import Path
from typing import Any
from xml.etree import ElementTree as ET

import yaml

from analizator.artifacts.evtx_binxml import Node
from analizator.artifacts.evtx_file import to_event
from analizator.detect.evtx_rules import Pack, load


def element(el: ET.Element) -> Node:
    name = el.tag.rsplit("}", 1)[-1]
    children: list[Any] = [element(child) for child in el]
    if not children and el.text is not None:
        children.append(el.text)
    return Node(name, dict(el.attrib), children)


def check(root: Path) -> dict[str, Any]:
    pack = load(str(root))
    stats: Counter[str] = Counter()
    unmatched: list[str] = []
    malformed: list[str] = []
    for path in sorted(root.rglob("*.y*ml")):
        if path.is_symlink() or not path.is_file() or path.stat().st_size > 1 << 20:
            continue
        name = str(path.relative_to(root))
        try:
            docs = list(yaml.safe_load_all(path.read_text(encoding="utf-8-sig")))
        except (OSError, ValueError, RecursionError, yaml.YAMLError):
            continue
        for i, doc in enumerate(docs, 1):
            if not isinstance(doc, dict) or not isinstance(doc.get("detection"), dict):
                continue
            key = f"{name}#{i}"
            if key in pack.skipped:
                continue
            sample = doc.get("sample-evtx") or doc.get("hayabusa-sample-evtx")
            if not isinstance(sample, str) or not sample.lstrip().startswith("<Event"):
                stats["without_inline_xml"] += 1
                continue
            try:
                data = to_event(element(ET.fromstring(sample.strip())))
                if data is None:
                    raise ValueError("missing System")
            except (ET.ParseError, ValueError, RecursionError):
                malformed.append(key)
                continue
            single = Pack(aliases=pack.aliases, expansions=pack.expansions)
            single.add(doc, key)
            if any(entry.plan for group in [single.general, *single.indexed.values()] for entry in group):
                stats["requires_sequence"] += 1
                continue
            row = {"id": 1, "source_path": name, "timestamp_ns": 0, "data": data}
            if next(single.match([row]), None) is None:
                unmatched.append(key)
            else:
                stats["matched_example"] += 1
    return {"loaded": dict(pack.counts), "skipped": pack.skipped, "examples": dict(stats),
            "unmatched_xml": unmatched, "invalid_xml": malformed}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("rules", type=Path, help="Local Hayabusa rule directory")
    args = parser.parse_args()
    if not args.rules.is_dir():
        parser.error("Expected a directory")
    result = check(args.rules)
    print(json.dumps(result, indent=2))
    return int(not result["loaded"].get("hayabusa_sigma") or bool(result["skipped"]))


if __name__ == "__main__":
    raise SystemExit(main())
