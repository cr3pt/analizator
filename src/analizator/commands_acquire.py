# FILE: src/analizator/commands_acquire.py
"""`analizator acquire`: RAW image of a file or block device with hashes and verification (T-013a)."""
import argparse
import json
import os
import platform
import sys
from dataclasses import asdict

from analizator import __version__
from analizator.acquire import acquire
from analizator.cli_output import printable
from analizator.commands import EXIT_INTEGRITY, EXIT_OK, _case, _dump
from analizator.contracts.types import ImageInfo
from analizator.hashing import LOGICAL_MEDIA
from analizator.imageio.ewf_writer import EwfMeta
from analizator.private_output import private_opener


def _sidecar(path: str, data: dict[str, object]) -> None:
    with open(path, "x", encoding="utf-8", opener=private_opener) as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.chmod(path, 0o400)


def cmd_acquire(a: argparse.Namespace) -> int:
    case = _case(a)
    try:
        if case:
            case.audit.append(case.examiner, "acquire_start", a.source,
                              details={"output": a.out, "tool_version": __version__, "host": platform.node()})
        try:
            meta = EwfMeta(a.case_number, a.evidence_number, a.description,
                           case.examiner if case else (a.examiner or ""), a.notes,
                           f"an {__version__}", f"{platform.system()} {platform.release()}")
            res = acquire(a.source, a.out, fmt=a.format, meta=meta, segment_size=a.segment_size << 20,
                          verify=not a.no_verify)
        except (Exception, KeyboardInterrupt) as exc:
            if case:
                action = "acquire_interrupted" if isinstance(exc, KeyboardInterrupt) else "acquire_failed"
                case.audit.append(case.examiner, action, a.source,
                                  details={"output": a.out, "error": str(exc)[:500] or type(exc).__name__})
            raise
        status = "verified" if res.verified is True else "mismatch" if res.verified is False else "unverified"
        info = {**res.to_json(), "verification_status": status, "tool_version": __version__,
                "host": platform.node(), "host_os": f"{platform.system()} {platform.release()}"}
        _sidecar(a.out + ".json", info)
        if case:
            if res.verified is True:
                case.db.add_evidence(ImageInfo(a.out, res.size, res.format, res.sector_size), res.digests)
            action = {"verified": "acquire_done", "mismatch": "acquire_mismatch",
                      "unverified": "acquire_unverified"}[status]
            case.audit.append(case.examiner, action, a.out,
                              sha256=res.digests.sha256,
                              details={"source": a.source, "md5": res.digests.md5, "sha1": res.digests.sha1,
                                       "size": res.size, "bad_sectors": res.bad_sector_count,
                                       "verified": res.verified, "verification_status": status,
                                       "source_mounted": res.source_mounted,
                                       "format": res.format, "files": res.files, "digest_scope": LOGICAL_MEDIA,
                                       **res.read_details()})
    finally:
        if case:
            case.close()
    if a.json:
        _dump(info)
    else:
        d = res.digests
        print(f"{printable(a.out)}: {d.size} bytes, bad sectors {res.bad_sector_count}, "
              f"verification {status}\nMD5 {d.md5}\nSHA1 {d.sha1}\nSHA256 {d.sha256}\ndigest_scope={LOGICAL_MEDIA}")
        if res.bad_sector_count:
            print("warning: unreadable sectors were replaced with zeros; verification compares the copy, "
                  "not the missing source bytes")
        if res.source_mounted:
            print("warning: source (or a partition of it) was mounted; contents may have changed")
    return EXIT_INTEGRITY if res.verified is False else EXIT_OK


def cmd_collect(a: argparse.Namespace) -> int:
    """Logical acquisition of a directory (unlocked volume) into a PAX tar + hashed manifest."""
    from analizator.acquire_logical import collect

    case = _case(a)
    try:
        if case:
            case.audit.append(case.examiner, "collect_start", a.source,
                              details={"output": a.out, "tool_version": __version__, "host": platform.node()})
        try:
            res = collect(a.source, a.out)
        except Exception as exc:
            if case:
                case.audit.append(case.examiner, "collect_failed", a.source, details={"error": str(exc)[:500]})
            raise
        info = {**asdict(res), "errors": res.errors[:1000], "tool_version": __version__, "host": platform.node()}
        _sidecar(a.out + ".json", info)
        if case:
            case.audit.append(case.examiner, "collect_done", a.out, sha256=res.tar_sha256,
                              details={"source": a.source, "files": res.files, "bytes": res.bytes,
                                       "manifest": res.manifest, "manifest_sha256": res.manifest_sha256,
                                       "errors": len(res.errors), "skipped": len(res.skipped),
                                       "atime_unprotected": res.atime_unprotected})
    finally:
        if case:
            case.close()
    if a.json:
        _dump(info)
    else:
        print(f"{printable(a.out)}: {res.files} files, {res.bytes} bytes, {len(res.errors)} errors, "
              f"{len(res.skipped)} special files skipped\nSHA256 {res.tar_sha256}\nmanifest {res.manifest}")
    if res.atime_unprotected:
        print(f"warning: {res.atime_unprotected} files read on a writable mount without O_NOATIME; their atime "
              "on the source may have changed (manifest keeps the original). Mount the source read-only "
              "(macOS: mount -u -r, or a snapshot) before collecting.", file=sys.stderr)
    return EXIT_OK


def cmd_acquire_memory(a: argparse.Namespace) -> int:
    """Live RAM of THIS host (T-072): Linux /proc/kcore -> LiME; refused elsewhere with the reason."""
    from analizator.acquire_memory import DISK_FIRST, unsupported_reason
    from analizator.evidence_devices import storage

    print(DISK_FIRST, file=sys.stderr)
    if reason := unsupported_reason():
        raise OSError(reason)
    with storage(os.path.dirname(a.out) or ".", external=True) as (directory, disk):
        return _external_memory(a, str(directory / os.path.basename(a.out)), disk.serial)


def _external_memory(a: argparse.Namespace, output: str, serial: str) -> int:
    from analizator.acquire_memory import capture

    case = _case(a)
    try:
        if case:
            case.audit.append(case.examiner, "memory_acquire_start", "/proc/kcore",
                              details={"output": a.out, "tool_version": __version__, "host": platform.node()})
        try:
            res = capture(output)
            res.output = a.out
        except Exception as exc:
            if case:
                case.audit.append(case.examiner, "memory_acquire_failed", "/proc/kcore",
                                  details={"error": str(exc)[:500]})
            raise
        info = {**asdict(res), "format": "lime", "usb_identifier": serial, "atomic_snapshot": False, "tool_version": __version__, "host": platform.node(),
                "host_os": f"{platform.system()} {platform.release()}"}
        _sidecar(output + ".json", info)
        if case:
            case.audit.append(case.examiner, "memory_acquire_done", a.out, sha256=res.sha256,
                              details={"md5": res.md5, "sha1": res.sha1, "size": res.size,
                                       "ranges": len(res.ranges), "unreadable_pages": res.unreadable_pages})
    finally:
        if case:
            case.close()
    if a.json:
        _dump(info)
    else:
        print(f"{printable(a.out)}: {res.size} bytes, {len(res.ranges)} RAM range(s), unreadable pages {res.unreadable_pages}"
              f"\nMD5 {res.md5}\nSHA1 {res.sha1}\nSHA256 {res.sha256}")
    return EXIT_INTEGRITY if res.unreadable_pages else EXIT_OK
