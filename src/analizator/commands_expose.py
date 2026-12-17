# FILE: src/analizator/commands_expose.py
"""`analizator expose IMAGE MOUNTPOINT` (T-070): the decoded image as read-only files for other
tools (FUSE), like AIM's virtual dd. Without --partition: <name>.raw plus one file per partition
(<name>.pN.raw); with --partition N: only that partition, decrypted when an unlock option is given.
The evidence's file system is never mounted; the files themselves are read-only at every layer.
"""
import argparse
import os
import platform
import sys
from pathlib import Path
from typing import Any

from analizator import __version__
from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import _evidence_sha, printable, select_partition
from analizator.contracts.types import Partition
from analizator.expose import DirectSource, Window, WorkerSource
from analizator.fsbackend import WorkerFs
from analizator.isolated import IsolatedImage, open_evidence, partition_table
from analizator.unlock import audit_details, key_id, secret


def _check_mountpoint(path: str) -> None:
    if not os.path.isdir(path):
        raise ValueError(f"mount point {path} is not a directory")
    if os.listdir(path):
        raise ValueError(f"mount point {path} is not empty")


def sources(img: Any, a: argparse.Namespace, sandbox: bool) -> tuple[dict[str, Any], list[Any]]:
    """name -> source, plus the sources to close."""
    stem = Path(a.image.rstrip("/\\")).stem or "image"
    unlock, kid, shadow = secret(a), key_id(a), getattr(a, "shadow", None)
    if a.partition is not None or shadow is not None:
        part = select_partition(img, a.partition, sandbox=sandbox)
        fs = WorkerFs(img, part, sandbox=sandbox, unlock=unlock, key_id=kid, shadow=shadow)
        src: Any = (WorkerSource(fs, part.length, allow_smaller=bool(unlock or shadow is not None)) if unlock or shadow or isinstance(img, IsolatedImage)
                    else DirectSource(img, part))
        name = f"{stem}.p{part.index}" if a.partition is not None else stem
        return {f"{name}{f'.vss{shadow}' if shadow else ''}.raw": src}, [src]
    whole = Partition(0, 0, img.info().size, "whole image", "")
    base: Any = (WorkerSource(WorkerFs(img, whole, sandbox=sandbox), whole.length)
                 if isinstance(img, IsolatedImage) else DirectSource(img, whole))
    files = {f"{stem}.raw": base}
    try:
        for p in partition_table(img, sandbox).partitions:
            files[f"{stem}.p{p.index}.raw"] = Window(base, p.offset, p.length)
    except BaseException:
        base.close()
        raise
    return files, [base]


def cmd_expose(a: argparse.Namespace) -> int:
    from analizator import expose_fuse

    _check_mountpoint(a.mountpoint)
    expose_fuse.load_fuse()  # fail before touching the evidence
    sandbox = not getattr(a, "unsafe_no_sandbox", False)
    case = _case(a)
    unlock = secret(a)
    dmg = unlock[1] if unlock and unlock[0] == "password" and a.partition is None else None
    served = 0
    try:
        with open_evidence(a.image, sandbox=sandbox, secret=dmg) as img:
            files, opened = sources(img, a, sandbox)
            if case:
                case.audit.append(case.examiner, "expose_start", a.image, sha256=_evidence_sha(case, a.image),
                                  details={"mountpoint": os.path.abspath(a.mountpoint), "files": sorted(files),
                                           "partition": a.partition, "tool_version": __version__,
                                           "host": platform.node(), **audit_details(a)})
            print(f"exposing {len(files)} read-only file(s) at {printable(a.mountpoint)}; Ctrl+C or unmount to stop",
                  file=sys.stderr)
            try:
                expose_fuse.run(files, a.mountpoint)
            finally:
                for src in opened:
                    served += src.bytes_served
                    src.close()
    finally:
        if case:
            case.audit.append(case.examiner, "expose_stop", a.image, details={"bytes_served": served})
            case.close()
    return EXIT_OK


def add_parser(sub: Any, parents: list[argparse.ArgumentParser]) -> None:
    ex = sub.add_parser("expose", parents=parents,
                        help="show the decoded image (and partitions) as read-only files via FUSE")
    ex.add_argument("image")
    ex.add_argument("mountpoint", help="empty directory")
    ex.set_defaults(func=cmd_expose)
