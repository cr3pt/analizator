"""CLI command handlers. Evidence is opened read-only; outputs go to stdout, errors to stderr."""
import argparse
import getpass
import json
import sqlite3
import stat
import sys
import time
from contextlib import suppress
from dataclasses import asdict
from pathlib import Path
from typing import Any

from analizator import __version__, unlock
from analizator.audit import AuditLog, verify
from analizator.case_index import Results, stamp
from analizator.casedb import CaseDB
from analizator.cli_output import print_row, printable
from analizator.detect.hashlist import HashDB
from analizator.hashing import LOGICAL_MEDIA
from analizator.isolated import media_digests, open_evidence, partition_table
from analizator.private_output import private_directory, private_file, private_opener

EXIT_OK, EXIT_ERROR, EXIT_INTEGRITY, EXIT_PARTIAL = 0, 1, 3, 4
_ALGO_BY_LEN = {32: "md5", 40: "sha1", 64: "sha256"}
_CSV_TOKENS = {"sha-1", "sha1", "md5", "sha-256", "sha256"}


class Case:
    """Case directory: case.db + audit.jsonl (SPEC 4.3: must not be indexed by Spotlight)."""

    def __init__(self, path: str, examiner: str | None, allow_indexing: bool, *,
                 expected_directory: tuple[int, int] | None = None) -> None:
        p = Path(path)
        if sys.platform == "darwin" and not p.resolve().name.endswith(".noindex") and not allow_indexing:
            raise ValueError(
                "on macOS the case directory name must end with .noindex so Spotlight skips it "
                "(or pass --allow-indexing)"
            )
        if expected_directory is None:
            private_directory(p)
        else:
            # The encrypted-case wizard already created this exact directory on a mounted volume.
            # Do not recreate any missing parent if the volume disappears.
            existing = p.lstat()
            if not stat.S_ISDIR(existing.st_mode) or (existing.st_dev, existing.st_ino) != expected_directory:
                raise ValueError("The encrypted volume changed. Select it again.")
        private_file(p / ".metadata_never_index")
        self.dir = p
        self.examiner = examiner or _os_user()
        self.db = CaseDB(str(p / "case.db"))
        try:
            self.audit = AuditLog(str(p / "audit.jsonl"))
            self.recover_import_audit()
        except BaseException:
            self.db.close()
            raise

    def recover_import_audit(self) -> None:
        for import_id, receipt in self.db.pending_import_audit():
            if not isinstance(receipt, dict):
                raise ValueError("invalid pending detection audit record")
            action = receipt.pop("action", "import_detections")  # Receipts from older installs omitted the action.
            if set(receipt) != {"actor", "target", "sha256", "details"}:
                raise ValueError("invalid pending detection audit record")
            if action == "import_detections":
                self.audit.append_import_once(import_id, **receipt)
            elif action == "rematch_detections":
                self.audit.append_rematch_once(import_id, **receipt)
            else:
                raise ValueError("unknown pending detection audit action")
            self.db.acknowledge_import_audit(import_id)

    def close(self) -> None:
        self.db.close()


def _os_user() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - getuser can fail in minimal containers
        return "unknown"


def _case(a: argparse.Namespace) -> Case | None:
    return Case(a.case, a.examiner, a.allow_indexing) if a.case else None


def _dump(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def cmd_hash(a: argparse.Namespace) -> int:
    password = unlock.dmg_password(a)  # legal basis checked before any evidence is touched
    case = _case(a)
    try:
        with open_evidence(a.image, secret=password) as img:
            info = img.info()
            if case:
                case.audit.append(case.examiner, "hash_start", info.path,
                                  details={"size": info.size, "format": info.format,
                                           "tool_version": __version__, **unlock.audit_details(a)})
            before = ""
            if case:
                with suppress(OSError):
                    before = stamp(img, info.path)
            if getattr(a, "progress", False):
                start = time.monotonic()

                def report(done: int) -> None:
                    speed = done / max(time.monotonic() - start, 0.001) / (1 << 20)
                    print(f"progress: {100 * done / info.size:.2f}%  "
                          f"{done / (1 << 30):.2f}/{info.size / (1 << 30):.2f} GiB  "
                          f"{speed:.2f} MiB/s", file=sys.stderr, flush=True)

                d = media_digests(img, report)
            else:
                d = media_digests(img)
            if case and before:
                with suppress(OSError, sqlite3.Error, ValueError):
                    if stamp(img, info.path) == before:
                        Results(case.dir).put(d.sha256, "verified", before, True)
            stored: dict[str, str] = getattr(img, "stored_hashes", dict)()
        expect = a.expect.strip().lower() if a.expect else None
        algo = _ALGO_BY_LEN.get(len(expect)) if expect else None
        if expect and algo is None:
            raise ValueError("--expect must be a 32, 40 or 64 character hex digest")
        exp_bad = bool(expect and getattr(d, algo or "") != expect)
        stored_bad = [k for k, v in stored.items() if getattr(d, k) != v]
        mismatch = exp_bad or bool(stored_bad)
        if case:
            case.db.add_evidence(info, d)
            case.audit.append(case.examiner, "hash_mismatch" if mismatch else "hash_done", info.path,
                              sha256=d.sha256, details={"md5": d.md5, "sha1": d.sha1, "size": d.size,
                                                        "stored": stored, "digest_scope": LOGICAL_MEDIA})
    finally:
        if case:
            case.close()
    out = {"path": a.image, "format": info.format, "size": d.size, "md5": d.md5, "sha1": d.sha1,
           "sha256": d.sha256, "digest_scope": LOGICAL_MEDIA}
    if a.json:
        _dump({**out, "expect_match": None if not expect else not exp_bad,
               "stored": {k: {"value": v, "match": getattr(d, k) == v} for k, v in stored.items()}})
    else:
        print(f"{'size':8}{d.size}\n{'md5':8}{d.md5}\n{'sha1':8}{d.sha1}\n{'sha256':8}{d.sha256}")
        print(f"digest_scope={LOGICAL_MEDIA}")
        for k, v in stored.items():
            print(f"{'stored':8}{k}={v} {'OK' if getattr(d, k) == v else 'MISMATCH'}")
    if exp_bad:
        print(f"MISMATCH: expected {algo} {expect}", file=sys.stderr)
    for k in stored_bad:
        print(f"MISMATCH: stored {k} {stored[k]} != computed {getattr(d, k)}", file=sys.stderr)
    return EXIT_INTEGRITY if mismatch else EXIT_OK


def cmd_partitions(a: argparse.Namespace) -> int:
    password = unlock.dmg_password(a)
    case = _case(a)
    try:
        with open_evidence(a.image, secret=password) as img:
            table = partition_table(img)
        if case:
            case.audit.append(case.examiner, "partitions_scan", a.image,
                              details={"scheme": table.scheme, "count": len(table.partitions),
                                       **unlock.audit_details(a)})
    finally:
        if case:
            case.close()
    if a.json:
        _dump({"scheme": table.scheme, "warnings": list(table.warnings),
               "partitions": [asdict(p) for p in table.partitions]})
        return EXIT_OK
    print(f"scheme: {printable(table.scheme or 'none')}")
    for p in table.partitions:
        print(f"{p.index:>3}  {printable(p.type_id):<38} offset={p.offset} length={p.length} {printable(p.label or '')}".rstrip())
    for w in table.warnings:
        print(f"warning: {printable(w)}", file=sys.stderr)
    return EXIT_OK


def cmd_export_artifact(a: argparse.Namespace) -> int:
    case = _case(a)
    if case is None:
        raise ValueError("--case is required for export-artifact")
    try:
        row = case.db.artifact(a.id)
        if row is None:
            raise ValueError("artifact not found")
        payload = json.dumps(row, ensure_ascii=False, indent=2).encode("utf-8") + b"\n"
        with open(a.out, "xb", opener=private_opener) as stream:
            stream.write(payload)
        case.audit.append(case.examiner, "artifact_export", str(a.id),
                          details={"path": str(Path(a.out).absolute()), "bytes": len(payload)})
        return EXIT_OK
    finally:
        case.close()


def cmd_audit_verify(a: argparse.Namespace) -> int:
    res = verify(a.file)
    if a.json:
        _dump(asdict(res))
    elif res.ok:
        print(f"OK: {res.entries} entries, head {res.head}")
    else:
        print(f"FAILED at line {res.line}: {res.error} ({res.entries} valid entries before)")
    return EXIT_OK if res.ok else EXIT_INTEGRITY


def _sniff(path: str) -> str:
    with open(path, "rb") as fh:
        if fh.read(16) == b"SQLite format 3\x00":
            return "nsrl-sqlite"
    with open(path, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if line and not line.startswith("#"):
                tokens = {t.strip().strip('"').lower() for t in line.split(",")}
                return "csv" if tokens & _CSV_TOKENS else "lines"
    return "lines"


def cmd_hashdb_import(a: argparse.Namespace) -> int:
    fmt = _sniff(a.file) if a.format == "auto" else a.format
    db = HashDB(a.db)
    try:
        if fmt == "nsrl-sqlite":
            algos = tuple(x.strip() for x in a.algos.split(",") if x.strip())
            stats = db.import_nsrl_sqlite(a.name, a.file, algos, a.disposition)
        else:
            importer = db.import_csv if fmt == "csv" else db.import_lines
            with open(a.file, encoding="utf-8", errors="replace") as fh:
                stats = importer(a.name, a.disposition, fh, Path(a.file).name)
    finally:
        db.close()
    print(f"format={fmt} added={stats.added} invalid={stats.invalid}")
    return EXIT_OK


def cmd_hashdb_lookup(a: argparse.Namespace) -> int:
    if not Path(a.db).is_file():
        raise ValueError(f"hash database not found: {a.db}")
    db = HashDB(a.db)
    try:
        matches = db.lookup(a.hash)
    finally:
        db.close()
    for m in matches:
        print_row(m.list, m.disposition, m.algo, m.label or "")
    if not matches:
        print("no match")
    return EXIT_OK
