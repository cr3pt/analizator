"""Windows inspection of in-image files and stored case events."""
import argparse
import hashlib
import json
import sys
from typing import Any

from analizator.commands import EXIT_INTEGRITY, EXIT_OK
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


def apply_rules(case: Any, pack: Any, root: str) -> dict[str, Any]:
    digest = hashlib.sha256("".join(sorted(pack.fingerprints)).encode()).hexdigest()
    stats = case.db.store_evtx_rules(pack.match(case.db.iter_evtx())) if pack.counts else {}
    summary = {"rules": dict(pack.counts), "skipped": len(pack.skipped), "stored": sum(stats.values()),
               "by_severity": dict(stats), "rules_sha256": digest}
    if pack.diagnostics:
        summary["plan_diagnostics"] = dict(pack.diagnostics)
    if pack.incomplete:
        summary["missing_source_values"] = dict(pack.incomplete)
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
        print(json.dumps(summary, indent=2))
        return EXIT_OK if pack.counts else 1
    finally:
        db.close()
