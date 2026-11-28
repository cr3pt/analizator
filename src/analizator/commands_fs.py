"""Filesystem-level CLI commands: ls, scan, timeline. Evidence is only read (SPEC 4.1)."""
import argparse
import contextlib
import json
import sys
from collections import Counter
from collections.abc import Callable, Iterator
from pathlib import Path
from typing import Any
from zoneinfo import ZoneInfo, ZoneInfoNotFoundError

from analizator import __version__
from analizator import timeline as tl
from analizator.commands import EXIT_OK, _case
from analizator.contracts.types import Artifact, FileEntry, Partition
from analizator.detect.hashlist import HashDB, scan_hashes
from analizator.detect.persistence_launchd import scan_launchd
from analizator.detect.signatures import scan_signatures
from analizator.imageio import open_image
from analizator.partitions import scan as scan_partitions
from analizator.timeutil import to_iso

MAX_WARNINGS = 20


def default_fs_factory(img: Any, part: Partition) -> Any:
    from analizator.fs.tsk import FilesystemOpenError, TskVolume

    try:
        return TskVolume(img, part).open_filesystem()
    except FilesystemOpenError as exc:
        raise RuntimeError(f"cannot open filesystem: {exc}") from exc


FS_FACTORY: Callable[[Any, Partition], Any] = default_fs_factory


def select_partition(img: Any, index: int | None) -> Partition:
    table = scan_partitions(img)
    if not table.partitions:
        if index not in (None, 0):
            raise ValueError("image has no partition table; omit --partition")
        return Partition(0, 0, img.info().size, "none", "")
    if index is None:
        avail = ", ".join(str(p.index) for p in table.partitions)
        raise ValueError(f"--partition is required; available: {avail}")
    for p in table.partitions:
        if p.index == index:
            return p
    raise ValueError(f"no partition {index}")


def _check_tz(tz: str | None) -> None:
    if tz:
        try:
            ZoneInfo(tz)
        except (ZoneInfoNotFoundError, ValueError) as exc:
            raise ValueError(f"unknown time zone {tz!r}") from exc


@contextlib.contextmanager
def opened(a: argparse.Namespace) -> Iterator[tuple[Any, Any, Partition]]:
    _check_tz(a.tz)
    with open_image(a.image) as img:
        part = select_partition(img, a.partition)
        yield img, FS_FACTORY(img, part), part


def printable(s: str) -> str:
    """Neutralise terminal control sequences coming from hostile file names."""
    return "".join(c if c.isprintable() else f"\\u{ord(c):04x}" for c in s)


def _warn(errors: list[str]) -> None:
    uniq = list(dict.fromkeys(errors))
    for e in uniq[:MAX_WARNINGS]:
        print(f"warning: {printable(e)}", file=sys.stderr)
    if len(uniq) > MAX_WARNINGS:
        print(f"warning: ... {len(uniq) - MAX_WARNINGS} more", file=sys.stderr)


def _children(fs: Any, path: str) -> Iterator[FileEntry]:
    """Direct children only; relies on walk() yielding a directory's entries before descending."""
    base = path.rstrip("/")
    for e in fs.walk(path):
        if e.path.rsplit("/", 1)[0] != base:
            break
        yield e


def _row(e: FileEntry, tz: str | None) -> dict[str, Any]:
    def t(ns: int | None) -> str | None:
        return None if ns is None else to_iso(ns, tz)

    return {"path": e.path, "inode": e.inode, "kind": e.kind, "size": e.size, "allocated": e.allocated,
            "mtime": t(e.mtime_ns), "atime": t(e.atime_ns), "ctime": t(e.ctime_ns), "btime": t(e.btime_ns)}


def cmd_ls(a: argparse.Namespace) -> int:
    path = "/" + a.path.strip("/")
    with opened(a) as (_, fs, _part):
        entries = fs.walk(path) if a.recursive else _children(fs, path)
        for e in entries:
            row = _row(e, a.tz)
            if a.json:
                print(json.dumps(row))
            else:
                flag = " " if e.allocated else "*"
                print(f"{e.kind[0]}{flag} {e.size:>12} {row['mtime'] or '-':<32} {e.inode:>10} {printable(e.path)}")
        errors = list(getattr(fs, "errors", []))
    _warn(errors)
    return EXIT_OK


def _evidence_sha(case: Any, image: str) -> str | None:
    for ev in reversed(case.db.list_evidence()):
        if ev["path"] == image:
            return ev["sha256"]
    return None


def cmd_scan(a: argparse.Namespace) -> int:
    if not a.case:
        raise ValueError("--case is required for scan")
    if a.hashdb and not Path(a.hashdb).is_file():
        raise ValueError(f"hash database not found: {a.hashdb}")
    case = _case(a)
    assert case is not None
    hdb = HashDB(a.hashdb) if a.hashdb else None
    errors: list[str] = []
    counts: Counter[str] = Counter()
    severity: Counter[str] = Counter()
    try:
        with opened(a) as (_, fs, part):
            dets: list[tuple[str, Callable[[], Iterator[Artifact]]]] = []
            if not a.no_signatures:
                dets.append(("signatures", lambda: scan_signatures(fs, fs.walk(), errors)))
            if not a.no_launchd:
                dets.append(("launchd", lambda: scan_launchd(fs, fs.walk(), errors)))
            if hdb is not None:
                dets.append(("hashes", lambda: scan_hashes(fs, fs.walk(), hdb, errors)))
            if not dets:
                raise ValueError("no detectors enabled")
            case.audit.append(case.examiner, "scan_start", a.image, sha256=_evidence_sha(case, a.image),
                              details={"partition": part.index, "offset": part.offset, "fs_type": fs.fs_type,
                                       "detectors": [n for n, _ in dets], "hashdb": a.hashdb,
                                       "tool_version": __version__})
            for name, run in dets:
                for art in run():
                    case.db.add_artifact(art)
                    counts[name] += 1
                    severity[str(art.data.get("severity", "-"))] += 1
            errors += list(getattr(fs, "errors", []))
            fs_type = fs.fs_type
        case.audit.append(case.examiner, "scan_done", a.image,
                          details={"artifacts": dict(counts), "errors": len(dict.fromkeys(errors))})
    except Exception as exc:
        case.audit.append(case.examiner, "scan_failed", a.image, details={"error": str(exc)[:300]})
        raise
    finally:
        if hdb is not None:
            hdb.close()
        case.close()
    out = {"fs_type": fs_type, "artifacts": dict(counts), "by_severity": dict(severity),
           "errors": len(dict.fromkeys(errors))}
    if a.json:
        print(json.dumps(out, indent=2))
    else:
        print(f"fs_type={fs_type} artifacts={sum(counts.values())} errors={out['errors']}")
        for name, n in sorted(counts.items()):
            print(f"  {name}: {n}")
        for sev, n in sorted(severity.items()):
            print(f"  severity {sev}: {n}")
    _warn(errors)
    return EXIT_OK


def cmd_timeline(a: argparse.Namespace) -> int:
    case = None
    arts: list[Artifact] = []
    if a.case:
        if not (Path(a.case) / "case.db").is_file():
            raise ValueError(f"no case database in {a.case}")
        case = _case(a)
        assert case is not None
        arts = [Artifact(r["module"], r["kind"], r["source_path"], r["timestamp_ns"], r["data"],
                         tuple(r["attack"])) for r in case.db.artifacts()]
    try:
        with opened(a) as (_, fs, _part):
            events = tl.build(fs.walk(), arts)
            errors = list(getattr(fs, "errors", []))
        writer = tl.to_csv if a.format == "csv" else tl.to_json
        if a.out:
            with open(a.out, "w" if a.force else "x", encoding="utf-8", newline="") as fp:
                writer(events, fp, a.tz)
        else:
            writer(events, sys.stdout, a.tz)
        if case:
            case.audit.append(case.examiner, "timeline_export", a.image,
                              details={"format": a.format, "events": len(events), "out": a.out})
    finally:
        if case:
            case.close()
    _warn(errors)
    return EXIT_OK
