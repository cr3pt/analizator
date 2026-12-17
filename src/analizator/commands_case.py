# FILE: src/analizator/commands_case.py
"""Case annotations (T-034): notes, tags and bookmarks; every change goes to the audit log."""
import argparse
from pathlib import Path
from typing import Any

from analizator.audit import verify
from analizator.cli_output import print_row
from analizator.commands import EXIT_OK, Case, _case, _dump

TAG_MAX = 64
TEXT_MAX = 10_000


def _open(a: argparse.Namespace) -> Case:
    if not a.case:
        raise ValueError("--case is required")
    if not (Path(a.case) / "case.db").is_file():
        raise ValueError(f"no case database in {a.case}")
    # Annotations are evidence-handling records: never append to a broken chain.
    if not verify(str(Path(a.case) / "audit.jsonl")).ok:
        raise ValueError("audit log failed verification; refusing to modify the case")
    case = _case(a)
    assert case is not None
    return case


def _evidence_ids(case: Case) -> set[int]:
    return {int(e["id"]) for e in case.db.list_evidence()}


def _target(case: Case, a: argparse.Namespace) -> tuple[str, str]:
    """(target_type, target) after checking that the target exists in the case."""
    if a.artifact is not None:
        if a.file:
            raise ValueError("--file goes with --evidence, not --artifact")
        if case.db.artifact(a.artifact) is None:
            raise ValueError(f"no artifact {a.artifact} in the case")
        return "artifact", str(a.artifact)
    if a.evidence not in _evidence_ids(case):
        raise ValueError(f"no evidence {a.evidence} in the case")
    if a.file:
        if not a.file.startswith("/"):
            raise ValueError("--file must be an absolute path inside the evidence")
        return "file", f"{a.evidence}:{a.file}"
    return "evidence", str(a.evidence)


def _text(s: str, what: str, limit: int) -> str:
    s = s.strip()
    if not s or len(s) > limit or any(ord(c) < 32 and c not in "\t\n" for c in s):
        raise ValueError(f"{what} must be 1..{limit} printable characters")
    return s


def cmd_note(a: argparse.Namespace) -> int:
    case = _open(a)
    try:
        ttype, target = _target(case, a)
        body = _text(a.text, "note", TEXT_MAX)
        nid = case.db.add_note(ttype, target, body, case.examiner)
        case.audit.append(case.examiner, "note_added", f"{ttype}:{target}", details={"note_id": nid})
        print(nid)
        return EXIT_OK
    finally:
        case.close()


def cmd_tag(a: argparse.Namespace) -> int:
    case = _open(a)
    try:
        ttype, target = _target(case, a)
        name = _text(a.name, "tag", TAG_MAX)
        if "\n" in name or "\t" in name:
            raise ValueError("tag must be a single line")
        if a.remove:
            case.db.untag(ttype, target, name)
        else:
            case.db.tag(ttype, target, name)
        action = "tag_removed" if a.remove else "tag_added"
        case.audit.append(case.examiner, action, f"{ttype}:{target}", details={"tag": name})
        return EXIT_OK
    finally:
        case.close()


def cmd_bookmark(a: argparse.Namespace) -> int:
    case = _open(a)
    try:
        if a.evidence not in _evidence_ids(case):
            raise ValueError(f"no evidence {a.evidence} in the case")
        if not a.path.startswith("/"):
            raise ValueError("path must be absolute inside the evidence")
        comment = _text(a.comment, "comment", TEXT_MAX) if a.comment else ""
        bid = case.db.add_bookmark(a.evidence, a.path, comment)
        case.audit.append(case.examiner, "bookmark_added", f"file:{a.evidence}:{a.path}",
                          details={"bookmark_id": bid})
        print(bid)
        return EXIT_OK
    finally:
        case.close()


def annotations(db: Any) -> dict[str, Any]:
    return {"notes": db.all_notes(), "tags": db.all_tags(), "bookmarks": db.list_bookmarks()}


def _print_text(ann: dict[str, Any]) -> None:
    for n in ann["notes"]:
        print_row(f"note #{n['id']}", f"{n['target_type']}:{n['target']}", n["author"], n["body"])
    for t in ann["tags"]:
        print_row("tag", f"{t['target_type']}:{t['target']}", t["name"])
    for b in ann["bookmarks"]:
        print_row(f"bookmark #{b['id']}", f"file:{b['evidence_id']}:{b['path']}", b["comment"])


def cmd_annotations(a: argparse.Namespace) -> int:
    """Read-only listing; does not need a valid audit chain and writes nothing."""
    from analizator.casedb import CaseDB

    if not a.case or not (Path(a.case) / "case.db").is_file():
        raise ValueError("--case with an existing case database is required")
    db = CaseDB(str(Path(a.case) / "case.db"))
    try:
        ann = annotations(db)
    finally:
        db.close()
    if a.json:
        _dump(ann)
    else:
        _print_text(ann)
    return EXIT_OK


def add_parsers(sub: Any, case: argparse.ArgumentParser) -> None:
    def target_opts(p: argparse.ArgumentParser) -> None:
        g = p.add_mutually_exclusive_group(required=True)
        g.add_argument("--artifact", type=int, metavar="ID", help="artifact id (see report / GUI)")
        g.add_argument("--evidence", type=int, metavar="ID", help="evidence id (with --file: a file in it)")
        p.add_argument("--file", metavar="PATH", help="absolute path inside the evidence (needs --evidence)")

    no = sub.add_parser("note", parents=[case], help="attach a note to an artifact, file or evidence")
    target_opts(no)
    no.add_argument("text")
    no.set_defaults(func=cmd_note)
    tg = sub.add_parser("tag", parents=[case], help="tag an artifact, file or evidence")
    target_opts(tg)
    tg.add_argument("name")
    tg.add_argument("--remove", action="store_true", help="remove the tag instead")
    tg.set_defaults(func=cmd_tag)
    bm = sub.add_parser("bookmark", parents=[case], help="bookmark a file inside an evidence item")
    bm.add_argument("--evidence", type=int, required=True, metavar="ID")
    bm.add_argument("path")
    bm.add_argument("--comment", default="")
    bm.set_defaults(func=cmd_bookmark)
    an = sub.add_parser("annotations", parents=[case], help="list notes, tags and bookmarks of a case")
    an.add_argument("--json", action="store_true")
    an.set_defaults(func=cmd_annotations)
