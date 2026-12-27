# FILE: src/analizator/commands_case.py
"""Case annotations (T-034): notes, tags and bookmarks; every change goes to the audit log."""
import argparse
import re
import sqlite3
import stat
import time
from collections.abc import Iterator
from pathlib import Path
from typing import Any

from analizator.audit import verify
from analizator.cli_output import print_row
from analizator.commands import EXIT_INTEGRITY, EXIT_OK, Case, _case, _dump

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


def cmd_add_ad1(a: argparse.Namespace) -> int:
    """Register an AD1 segment set without routing it through disk parsers."""
    from analizator.isolated_ad1 import IsolatedAD1
    from analizator.worker.gate import require_worker_sandbox

    require_worker_sandbox()
    case = _open(a)
    try:
        path = Path(a.image).resolve(strict=True)
        before = path.stat()
        if not stat.S_ISREG(before.st_mode):
            raise ValueError("AD1 requires a regular file")
        case.audit.append(case.examiner, "ad1_start", str(path), details={"size": before.st_size})
        try:
            with IsolatedAD1(str(path)) as image:
                streams = image.hash_streams()
                items = image.items
                sizes = image.segment_sizes
                container = image.container_digests()
                after = path.stat()
                if (before.st_ino != after.st_ino or before.st_dev != after.st_dev
                        or before.st_mtime_ns != after.st_mtime_ns or before.st_ctime_ns != after.st_ctime_ns
                        or before.st_size != after.st_size or after.st_size != sizes[0] or sum(sizes) != container.size):
                    raise OSError("AD1 source changed during scan")
            eid, added = case.db.store_ad1(str(path), container, items, streams)
        except (OSError, RuntimeError, ValueError, sqlite3.Error) as exc:
            case.audit.append(case.examiner, "ad1_failed", str(path),
                              details={"error": type(exc).__name__})
            if isinstance(exc, sqlite3.Error):
                raise ValueError("AD1 database write failed") from exc
            raise
        case.audit.append(case.examiner, "ad1_added" if added else "ad1_duplicate", str(path),
                          container.sha256, {"evidence_id": eid, "items": len(items),
                                             "streams": len(streams), "size": container.size,
                                             "segment_sizes": sizes,
                                             "digest_scope": "physical_segments",
                                             "ftk_logical_verification": "not_performed"})
        print(f"evidence={eid} streams={len(streams)} added={int(added)} "
              "digest_scope=physical_segments ftk_logical_verification=not_performed")
        return EXIT_OK
    finally:
        case.close()


def _ftk_reference(path: Path) -> dict[str, str]:
    from analizator.imageio.blob import FileBlob

    limit = 1 << 20
    blob = FileBlob(str(path), regular_only=True)
    try:
        if blob.size > limit:
            raise ValueError("FTK log exceeds 1 MiB")
        raw = blob.pread(blob.size, 0)
        if len(raw) != blob.size:
            raise OSError("FTK log changed during the read")
    finally:
        blob.close()
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        lines = raw.decode("utf-16").splitlines()
    else:
        lines = raw.decode("utf-8-sig").splitlines()
    lines = [line.strip() for line in lines]
    headings = [i for i, line in enumerate(lines) if line.casefold() == "[computed hashes]"]
    if len(headings) != 1:
        raise ValueError("FTK log must contain one Computed Hashes section")
    result: dict[str, str] = {}
    for line in lines[headings[0] + 1:]:
        if not line and not result:
            continue
        if not line:
            break
        match = re.fullmatch(r"(MD5|SHA-?1) checksum:\s*([0-9a-f]+)", line, re.I)
        if not match:
            raise ValueError("unexpected entry in FTK Computed Hashes section")
        algo, digest = match[1].lower().replace("-", ""), match[2].lower()
        if algo in result or len(digest) != (32 if algo == "md5" else 40):
            raise ValueError("invalid or duplicate FTK checksum")
        result[algo] = digest
    if set(result) != {"md5", "sha1"}:
        raise ValueError("FTK log must contain both logical MD5 and SHA-1")
    return result


def cmd_verify_ad1_ftk(a: argparse.Namespace) -> int:
    """Compare the logical checksum with an explicitly chosen external reference log."""
    from analizator.isolated_ad1 import IsolatedAD1

    reference = _ftk_reference(Path(a.ftk_log).resolve(strict=True))
    path = Path(a.image).resolve(strict=True)
    if not stat.S_ISREG(path.stat().st_mode):
        raise ValueError("AD1 requires a regular file")
    with IsolatedAD1(str(path)) as image:
        md5, sha1 = image.ftk_logical_digests()
    calculated = {"md5": md5, "sha1": sha1}
    matches = calculated == reference
    _dump({"scope": "ftk_logical_image", "status": "match" if matches else "mismatch",
           "calculated": calculated, "reference": reference})
    return EXIT_OK if matches else EXIT_INTEGRITY


def cmd_match_ad1(a: argparse.Namespace) -> int:
    """Compare recorded stream hashes without opening the original segment."""
    from analizator.detect.hashlist import compare_streams
    from analizator.hashing import Digests

    case = _open(a)
    try:
        eid = a.evidence
        if not any(e["id"] == eid and e["format"] == "ad1" for e in case.db.list_evidence()):
            raise ValueError("expected an AD1 evidence ID")
        database = str(Path(a.hashdb).resolve())
        target = f"ad1://{eid}"
        case.audit.append(case.examiner, "ad1_compare_start", target, details={"database": database})
        try:
            digests: dict[int, Digests] = {}
            names: dict[int, str] = {}
            for row in case.db.ad1_streams(eid):
                key = row.get("item_id")
                if (type(key) is not int or key in digests or row.get("evidence_id") != eid
                        or not isinstance(row.get("name"), str)
                        or type(row.get("size")) is not int or row["size"] < 0):
                    raise ValueError("invalid AD1 record")
                for algo, length in (("md5", 32), ("sha1", 40), ("sha256", 64)):
                    value = row.get(algo)
                    if type(value) is not str or len(value) != length or value.strip("0123456789abcdef"):
                        raise ValueError("invalid AD1 digest")
                digests[key] = Digests(row["size"], row["md5"], row["sha1"], row["sha256"])
                names[key] = row["name"]
            hits = compare_streams(database, digests)

            def records() -> Iterator[dict[str, Any]]:
                for item, matches in hits.items():
                    for hit in matches:
                        yield {
                            "evidence_id": eid, "item_id": item, "name": names[item],
                            "database": database, "list": hit.list, "label": hit.label,
                            "disposition": hit.disposition, "algo": hit.algo,
                            "digest": getattr(digests[item], hit.algo),
                            "severity": "high" if hit.disposition == "bad" else "info",
                        }

            added = case.db.append_ad1_hits(eid, records())
        except (OSError, ValueError, sqlite3.Error) as exc:
            case.audit.append(case.examiner, "ad1_compare_failed", target,
                              details={"error": type(exc).__name__})
            if isinstance(exc, sqlite3.Error):
                raise ValueError("AD1 hash comparison failed") from exc
            raise
        case.audit.append(case.examiner, "ad1_compared", target, details={
            "database": database, "streams": len(digests), "matched_streams": len(hits),
            "matches": sum(map(len, hits.values())), "added": added})
        print(f"streams={len(digests)} matched={len(hits)} added={added}")
        return EXIT_OK
    finally:
        case.close()


def cmd_note(a: argparse.Namespace) -> int:
    case = _open(a)
    try:
        ttype, target = _target(case, a)
        body = _text(a.text, "note", TEXT_MAX)
        limit_text = getattr(a, "limitations", None)
        limitations = _text(limit_text, "conclusion limitations", TEXT_MAX) if limit_text is not None else None
        nid = case.db.add_note(ttype, target, body, case.examiner, limitations=limitations)
        details = {"note_id": nid}
        if limitations is not None:
            case.audit.append(case.examiner, "conclusion_added", f"{ttype}:{target}", details=details)
        else:
            case.audit.append(case.examiner, "note_added", f"{ttype}:{target}", details=details)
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



def cmd_apply_live_review(a: argparse.Namespace) -> int:
    from analizator.live_review import FOR_EXPORT, IMPORTANT, list_reviews, remove_applied

    case = _open(a)
    try:
        applied = waiting = 0
        for draft in list_reviews(case.dir):
            row = case.db._db.execute("SELECT id FROM artifacts WHERE review_key=?", (draft.key,)).fetchone()
            if row is None:
                waiting += 1
                continue
            target = str(row[0])
            tags = [name for name, enabled in ((IMPORTANT, draft.important), (FOR_EXPORT, draft.export)) if enabled]
            with case.db._db:
                # The note and tag links share one commit. Replaying a draft after interruption
                # does not duplicate its note. Never match on an image path or display text.
                if draft.note:
                    body = _text(draft.note, "note", TEXT_MAX)
                    case.db._db.execute(
                        "INSERT INTO notes(target_type,target,body,author,created_ns,limitations)"
                        " SELECT 'artifact',?,?,?,?,NULL WHERE NOT EXISTS (SELECT 1 FROM notes"
                        " WHERE target_type='artifact' AND target=? AND body=? AND author=? AND limitations IS NULL)",
                        (target, body, draft.author, time.time_ns(), target, body, draft.author))
                for name in tags:
                    case.db._db.execute("INSERT OR IGNORE INTO tags(name) VALUES(?)", (name,))
                    case.db._db.execute("INSERT OR IGNORE INTO tag_links"
                                        " SELECT id,'artifact',? FROM tags WHERE name=?", (target, name))
            case.audit.append(case.examiner, "live_review_applied", f"artifact:{target}",
                              details={"note": bool(draft.note), "tags": tags, "author": draft.author})
            remove_applied(case.dir, draft)
            applied += 1
        print(f"applied={applied} waiting={waiting}")
        return EXIT_OK
    finally:
        case.close()


def cmd_export_marked(a: argparse.Namespace) -> int:
    import json

    from analizator.live_review import FOR_EXPORT
    from analizator.private_output import check_destination, private_opener

    case = _open(a)
    try:
        ids = [row[0] for row in case.db._db.execute(
            "SELECT a.id FROM artifacts a JOIN tag_links l ON l.target=CAST(a.id AS TEXT)"
            " JOIN tags t ON t.id=l.tag_id WHERE l.target_type='artifact' AND t.name=? ORDER BY a.id",
            (FOR_EXPORT,))]
        if not ids:
            raise ValueError("No saved artifacts marked for export")
        check_destination(a.out)
        with open(a.out, "x", encoding="utf-8", opener=private_opener) as stream:
            stream.write('{"schema_version":1,"scope":"marked_artifacts","artifacts":[\n')
            for index, ident in enumerate(ids):
                if index:
                    stream.write(",\n")
                stream.write(json.dumps(case.db.artifact(ident), ensure_ascii=True))
            stream.write("\n]}\n")
        case.audit.append(case.examiner, "marked_artifacts_export", "artifact",
                          details={"path": str(Path(a.out).absolute()), "count": len(ids)})
        print(f"exported={len(ids)}")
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
        if (limits := n.get("limitations")) is not None:
            print_row(f"conclusion #{n['id']}", f"{n['target_type']}:{n['target']}", n["author"], n["body"], limits)
        else:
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


def cmd_evidence_status(a: argparse.Namespace) -> int:
    from analizator.case_evidence_status import inventory

    if not a.case:
        raise ValueError("--case with an existing case database is required")
    result = inventory(Path(a.case), check_paths=a.check_paths)
    if a.json:
        _dump(result)
    else:
        audit = result["audit"]
        print_row("audit", "ok" if audit["ok"] else "failed", audit["entries"], audit["error"] or "-")
        print("Evidence content was not rechecked.")
        for row in result["evidence"]:
            print_row(row["evidence_id"] or "audit-only", row["verification"], row["availability"],
                      row["digest_scope"] or "-", row["sha256"] or "-", row["path"],
                      row["read_status"], f"substituted_sectors={row['bad_sectors']}"
                      if row["bad_sectors"] is not None else "substituted_sectors=unknown")
    return EXIT_OK if result["audit"]["ok"] else EXIT_INTEGRITY


def add_parsers(sub: Any, case: argparse.ArgumentParser) -> None:
    def target_opts(p: argparse.ArgumentParser) -> None:
        g = p.add_mutually_exclusive_group(required=True)
        g.add_argument("--artifact", type=int, metavar="ID", help="artifact id (see report / GUI)")
        g.add_argument("--evidence", type=int, metavar="ID", help="evidence id (with --file: a file in it)")
        p.add_argument("--file", metavar="PATH", help="absolute path inside the evidence (needs --evidence)")

    ad1 = sub.add_parser("add-ad1", parents=[case], help="register AD1 and stream hashes in an existing case")
    ad1.add_argument("image")
    ad1.set_defaults(func=cmd_add_ad1)

    ftk = sub.add_parser("verify-ad1-ftk", help="compare an AD1 logical checksum with its FTK Imager log")
    ftk.add_argument("image")
    ftk.add_argument("--ftk-log", required=True, metavar="FILE")
    ftk.set_defaults(func=cmd_verify_ad1_ftk)

    match = sub.add_parser("match-ad1", parents=[case], help="compare saved AD1 hashes offline")
    match.add_argument("--evidence", required=True, type=int, metavar="ID")
    match.add_argument("--hashdb", required=True, metavar="FILE")
    match.set_defaults(func=cmd_match_ad1)

    review = sub.add_parser("apply-live-review", parents=[case], help="attach saved scan review drafts to exact results")
    review.set_defaults(func=cmd_apply_live_review)
    marked = sub.add_parser("export-marked", parents=[case], help="export saved artifacts marked for export")
    marked.add_argument("--out", required=True)
    marked.set_defaults(func=cmd_export_marked)

    no = sub.add_parser("note", parents=[case], help="attach a note to an artifact, file or evidence")
    target_opts(no)
    no.add_argument("--limitations", metavar="TEXT",
                    help="record an explicit examiner conclusion with limits; needs --artifact or --evidence without --file")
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
    status = sub.add_parser("evidence-status", parents=[case], help="read the case evidence inventory and recorded verification")
    status.add_argument("--check-paths", action="store_true", help="check saved absolute paths (trusted case only)")
    status.add_argument("--json", action="store_true")
    status.set_defaults(func=cmd_evidence_status)
