# FILE: src/analizator/commands_acquire.py
"""`analizator acquire`: RAW image of a file or block device with hashes and verification (T-013a)."""
import argparse
import json
import os
import platform

from analizator import __version__
from analizator.acquire import acquire
from analizator.commands import EXIT_INTEGRITY, EXIT_OK, _case, _dump
from analizator.contracts.types import ImageInfo


def _sidecar(path: str, data: dict[str, object]) -> None:
    with open(path, "x", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.chmod(path, 0o444)


def cmd_acquire(a: argparse.Namespace) -> int:
    case = _case(a)
    try:
        if case:
            case.audit.append(case.examiner, "acquire_start", a.source,
                              details={"output": a.out, "tool_version": __version__, "host": platform.node()})
        try:
            res = acquire(a.source, a.out, verify=not a.no_verify)
        except Exception as exc:
            if case:
                case.audit.append(case.examiner, "acquire_failed", a.source, details={"error": str(exc)[:500]})
            raise
        meta = {**res.to_json(), "tool_version": __version__, "host": platform.node(),
                "host_os": f"{platform.system()} {platform.release()}"}
        _sidecar(a.out + ".json", meta)
        bad = res.verified is False
        if case:
            case.db.add_evidence(ImageInfo(a.out, res.size, "raw", res.sector_size), res.digests)
            case.audit.append(case.examiner, "acquire_mismatch" if bad else "acquire_done", a.out,
                              sha256=res.digests.sha256,
                              details={"source": a.source, "md5": res.digests.md5, "sha1": res.digests.sha1,
                                       "size": res.size, "bad_sectors": res.bad_sector_count,
                                       "verified": res.verified, "source_mounted": res.source_mounted})
    finally:
        if case:
            case.close()
    if a.json:
        _dump(meta)
    else:
        d = res.digests
        print(f"{a.out}: {d.size} bytes, bad sectors {res.bad_sector_count}, "
              f"verified {res.verified}\nMD5 {d.md5}\nSHA1 {d.sha1}\nSHA256 {d.sha256}")
        if res.source_mounted:
            print("warning: source (or a partition of it) was mounted; contents may have changed")
    return EXIT_INTEGRITY if bad else EXIT_OK
