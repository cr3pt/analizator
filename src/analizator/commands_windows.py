"""Windows inspection of in-image files and stored case events."""
import argparse
import hashlib
import json
import sys
from collections.abc import Callable
from dataclasses import replace
from typing import Any

from analizator.commands import EXIT_INTEGRITY, EXIT_OK, EXIT_PARTIAL
from analizator.contracts.types import Artifact


def cmd_records(a: argparse.Namespace) -> int:
    from analizator.commands_fs import opened, printable

    if not 1 <= a.limit <= 100000 or len(a.query) > 1024 or not a.path.startswith("/"):
        raise ValueError("use an absolute in-image path, query <= 1024 and limit 1..100000")

    def emit(art: Artifact) -> None:
        print(json.dumps({"format": art.kind, "path": art.source_path, "record": art.data}))

    with opened(a) as (_, fs, _part):
        errors = fs.windows_records(a.path, a.query, a.regex, a.limit, emit)
    for error in errors:
        print(printable(error), file=sys.stderr)
    return EXIT_OK


def apply_rules(case: Any, pack: Any, root: str, *, on_hit: Callable[[Artifact], Artifact] | None = None) -> dict[str, Any]:
    from analizator.detect.evtx_rules import SKIP_SCHEMA_VERSION

    digest = hashlib.sha256("".join(sorted(pack.fingerprints)).encode()).hexdigest()
    # Identify the effective set, not the mutable path from which it was loaded.
    # This annotation is not part of a hit's deduplication key: a repeated hit
    # retains the ruleset that first produced its saved record.
    ruleset = {"id": f"evtx-sha256:{digest}", "sha256": digest}
    matches = (replace(hit, data={**hit.data, "ruleset": ruleset}) for hit in pack.match(case.db.iter_evtx()))
    stats = {}
    if pack.counts:
        stats = case.db.store_evtx_rules(matches, on_hit=on_hit) if on_hit else case.db.store_evtx_rules(matches)
    summary = {"rules": dict(pack.counts), "skipped": len(pack.skipped), "stored": sum(stats.values()),
               "by_severity": dict(stats), "rules_sha256": digest, "ruleset": ruleset,
               "skipped_categories_schema": SKIP_SCHEMA_VERSION, "skipped_categories": pack.skipped_categories()}
    if pack.diagnostics:
        summary["plan_diagnostics"] = dict(pack.diagnostics)
    if pack.incomplete:
        summary["missing_source_values"] = dict(pack.incomplete)
    if pack.malformed:
        summary["malformed_records"] = pack.malformed
    summary["status"] = ("partial" if pack.skipped or pack.incomplete or pack.malformed or not pack.counts
                         else "complete")
    case.audit.append(case.examiner, "evtx_rules", root, sha256=digest, details=summary)
    return summary


def cmd_evtx_rules(a: argparse.Namespace) -> int:
    from analizator.commands_report import _open
    from analizator.detect.evtx_rules import load

    case, db, res, _ = _open(a, "evtx-rules")
    try:
        if not case or not res.ok:
            print("Audit chain BROKEN. No rules applied.", file=sys.stderr)
            return EXIT_INTEGRITY
        pack = load(a.rules)
        summary = apply_rules(case, pack, a.rules)
        if a.show_skipped:
            summary["reasons"] = pack.skipped
            summary["reason_codes"] = pack.reason_codes()
        print(json.dumps(summary, indent=2))
        if not pack.counts:
            return 1
        return EXIT_PARTIAL if summary["status"] == "partial" and getattr(a, "fail_on_partial", False) else EXIT_OK
    finally:
        db.close()
