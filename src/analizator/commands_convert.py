# FILE: src/analizator/commands_convert.py
"""`analizator convert` (T-065): any supported evidence -> new RAW or E01, like FTK Imager
"Export Disk Image" / AIM "save as".

Containers (E01, DMG, VMDK, VHD(X), qcow2, sparse*) are decoded only in the sandboxed worker,
which streams the bytes; the parent hashes them (MD5/SHA-1/SHA-256) and writes the new image
exclusively (0400), then re-reads it to verify, as `acquire` does. `--partition N` converts one
partition; with an unlock option it is written decrypted (BitLocker, LUKS, VeraCrypt), which needs
--legal-basis; `--shadow N` writes that Volume Shadow Copy of the NTFS volume (T-066).
Without --partition an unlock option only opens an encrypted DMG.
The source is never written.
"""
import argparse
import hashlib
import os
import platform
import time
from typing import Any

from analizator import __version__
from analizator.acquire import AcquireResult, _verify, _write_e01, _write_raw
from analizator.cli_output import printable
from analizator.commands import EXIT_INTEGRITY, EXIT_OK, _case, _dump
from analizator.commands_acquire import _sidecar
from analizator.commands_fs import _evidence_sha, select_partition
from analizator.contracts.types import ImageInfo, Partition
from analizator.fsbackend import WorkerFs
from analizator.hashing import CHUNK, LOGICAL_MEDIA, Digests
from analizator.imageio.ewf_writer import EwfMeta
from analizator.isolated import IsolatedImage, open_evidence
from analizator.unlock import audit_details, key_id, secret


class _Hasher:
    def __init__(self, sink: Any) -> None:
        self.sink, self.h = sink, [hashlib.md5(), hashlib.sha1(), hashlib.sha256()]
        self.size = 0

    def write(self, data: bytes) -> None:
        for h in self.h:
            h.update(data)
        self.sink.write(data)
        self.size += len(data)

    def digests(self) -> Digests:
        return Digests(self.size, *(h.hexdigest() for h in self.h))


def _stream(img: Any, part: Partition, unlock: tuple[str, str] | None, kid: str | None, sandbox: bool,
            sink: Any, shadow: int | None = None) -> Digests:
    out = _Hasher(sink)
    if unlock is None and shadow is None and not isinstance(img, IsolatedImage):  # plain RAW: nothing to decode
        off = 0
        while off < part.length:
            data = img.read_at(part.offset + off, min(CHUNK, part.length - off))
            if not data:
                raise OSError(f"short read at {part.offset + off}")
            out.write(data)
            off += len(data)
    else:
        WorkerFs(img, part, sandbox=sandbox, unlock=unlock, key_id=kid, shadow=shadow).dump(
            lambda _off, data: out.write(data))
    return out.digests()


def _target(img: Any, a: argparse.Namespace, sandbox: bool) -> Partition:
    if a.partition is None:
        return Partition(0, 0, img.info().size, "whole image", "")
    return select_partition(img, a.partition, sandbox=sandbox)


def convert(a: argparse.Namespace) -> tuple[AcquireResult, dict[str, str]]:
    sandbox = not getattr(a, "unsafe_no_sandbox", False)
    unlock, kid = secret(a), key_id(a)
    if os.path.lexists(a.out):
        raise FileExistsError(f"{a.out} exists; images are never overwritten")
    dmg = unlock[1] if unlock and unlock[0] == "password" else None
    with open_evidence(a.image, sandbox=sandbox, secret=dmg) as img:
        part = _target(img, a, sandbox)
        sector = img.info().sector_size or 512
        res = AcquireResult(a.image, a.out, part.length, sector, Digests(0, "", "", ""), format=a.format,
                            started_ns=time.time_ns())
        whole = a.partition is None and getattr(a, "shadow", None) is None
        stored = dict(img.stored_hashes()) if isinstance(img, IsolatedImage) and whole else {}
        meta = EwfMeta(a.case_number, a.evidence_number, a.description or f"converted from {os.path.basename(a.image)}",
                       a.examiner or "", a.notes, f"an {__version__}", f"{platform.system()} {platform.release()}")

        def run(sink: Any) -> Digests:
            return _stream(img, part, unlock if a.partition is not None else None, kid, sandbox, sink,
                           getattr(a, "shadow", None))

        res.digests, res.files = (_write_raw(a.out, run) if a.format == "raw"
                                  else _write_e01(a.out, res, meta, a.segment_size << 20, False, run))
    for name in res.files:
        os.chmod(name, 0o400)
    res.finished_ns = time.time_ns()
    if not a.no_verify:
        res.verified = _verify(a.format, res.files, res.digests)
    return res, stored


def cmd_convert(a: argparse.Namespace) -> int:
    if a.format is None:
        a.format = "e01" if a.out.lower().endswith(".e01") else "raw"
    case = _case(a)
    if case is not None:
        a.examiner = case.examiner
    try:
        if case:
            case.audit.append(case.examiner, "convert_start", a.image, sha256=_evidence_sha(case, a.image),
                              details={"output": a.out, "partition": a.partition, "format": a.format,
                                       "tool_version": __version__, **audit_details(a)})
        try:
            res, stored = convert(a)
        except Exception as exc:
            if case:
                case.audit.append(case.examiner, "convert_failed", a.image, details={"error": str(exc)[:500]})
            raise
        d = res.digests
        stored_ok = None if not stored.get("md5") else stored["md5"].lower() == d.md5
        info = {**res.to_json(), "partition": a.partition, "shadow": getattr(a, "shadow", None),
                "decrypted": bool(audit_details(a)),
                "source_stored_md5_match": stored_ok, "tool_version": __version__, "host": platform.node()}
        _sidecar(a.out + ".json", info)
        bad = res.verified is False or stored_ok is False
        if case:
            case.db.add_evidence(ImageInfo(a.out, res.size, res.format, res.sector_size), d)
            case.audit.append(case.examiner, "convert_mismatch" if bad else "convert_done", a.out, sha256=d.sha256,
                              details={"source": a.image, "md5": d.md5, "sha1": d.sha1, "size": d.size,
                                       "verified": res.verified, "source_stored_md5_match": stored_ok,
                                       "files": res.files, "digest_scope": LOGICAL_MEDIA})
    finally:
        if case:
            case.close()
    if a.json:
        _dump(info)
    else:
        print(f"{printable(a.out)}: {d.size} bytes, verified {res.verified}, source stored MD5 match {stored_ok}\n"
              f"MD5 {d.md5}\nSHA1 {d.sha1}\nSHA256 {d.sha256}\ndigest_scope={LOGICAL_MEDIA}")
    return EXIT_INTEGRITY if bad else EXIT_OK


def add_parser(sub: Any, parents: list[argparse.ArgumentParser]) -> None:
    cv = sub.add_parser("convert", parents=parents,
                        help="write any supported image (or one partition, optionally decrypted) as new RAW/E01")
    cv.add_argument("image")
    cv.add_argument("--out", required=True, help="new image (never overwritten); .E01 selects E01")
    cv.add_argument("--format", choices=("raw", "e01"), help="default: from --out extension")
    cv.add_argument("--segment-size", type=int, default=1500, metavar="MiB", help="E01 segment size")
    for name in ("case-number", "evidence-number", "description", "notes"):
        cv.add_argument(f"--{name}", default="", help="E01 header field")
    cv.add_argument("--no-verify", action="store_true", help="skip re-reading the new image")
    cv.add_argument("--json", action="store_true")
    cv.set_defaults(func=cmd_convert)
