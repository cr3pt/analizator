# FILE: src/analizator/commands_sigma.py
"""`analizator sigma-match` (T-042e): installed or given Sigma rules applied to the case's artifacts."""
import argparse
import json
from collections import Counter
from pathlib import Path

from analizator.commands import EXIT_INTEGRITY, EXIT_OK
from analizator.commands_report import _open
from analizator.detect import sigma_match


def rules_root(value: str) -> tuple[str, str]:
    """(directory of rules, label for the audit log) from 'installed[:NAME]' or a directory."""
    from analizator.rules import installed

    if installed.is_keyword(value):
        path, name = installed.sigma_dir(value)
        return path, name
    if not Path(value).is_dir():
        raise ValueError(f"{value} is not a directory of Sigma rules")
    return str(Path(value).resolve()), str(Path(value).resolve())


def cmd_sigma_match(a: argparse.Namespace) -> int:
    from analizator.rules.installed import use_lease

    with use_lease(a.rules):
        root, label = rules_root(a.rules)
        rs = sigma_match.load_rules(root, a.min_level)
    case, db, res, _ = _open(a, "sigma-match")
    try:
        arts = db.artifacts()
        found = list(sigma_match.match(rs.rules, arts, sigma_match.previous(arts)))
        if case:
            for art in found:
                db.add_artifact(art)
            case.audit.append(case.examiner, "sigma_match", label, details={
                "rules": len(rs.rules), "rules_skipped": len(rs.skipped), "matches": len(found),
                "min_level": a.min_level, "audit_ok": res.ok})
    finally:
        db.close()
    by_rule = Counter(str(f.data["title"]) for f in found)
    out = {"rules": len(rs.rules), "rules_skipped": len(rs.skipped), "matches": len(found),
           "stored": bool(case), "by_rule": dict(by_rule.most_common()),
           "skipped": rs.skipped if a.show_skipped else None}
    if a.json:
        print(json.dumps(out, indent=2, ensure_ascii=False))
    else:
        print(f"{len(rs.rules)} rules ({len(rs.skipped)} skipped as unsupported), {len(found)} new matches"
              + ("" if case else " (audit chain BROKEN: not stored)"))
        for title, n in by_rule.most_common(30):
            print(f"  {n:6d}  {title}")
    return EXIT_OK if res.ok else EXIT_INTEGRITY
