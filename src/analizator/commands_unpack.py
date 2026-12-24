# FILE: src/analizator/commands_unpack.py
"""CLI `unpack` (T-048): unpack an archived image next to the archive, through the sandboxed worker."""
import argparse
import getpass
import json
import os
import sys
import time
from typing import Any

from analizator.commands import EXIT_OK, _case
from analizator.commands_fs import printable
from analizator.hashing import CONTAINER_FILE, OUTPUT_FILE
from analizator.unpack import UnpackError, UnpackResult, unpack_archive

PROGRESS_EVERY_S = 5.0


def _password(a: argparse.Namespace) -> str | None:
    if a.password_env:
        value = os.environ.get(a.password_env, "")
        if not value:
            raise ValueError(f"${a.password_env} is empty or not set")
        return value
    if a.password_prompt:
        return getpass.getpass("Archive password: ") or None
    return None


def _progress() -> Any:
    state = {"t": time.monotonic()}

    def show(total: int) -> None:
        now = time.monotonic()
        if now - state["t"] >= PROGRESS_EVERY_S:
            state["t"] = now
            print(f"progress: unpacked {total / 2**30:.2f} GiB", file=sys.stderr, flush=True)

    return show


def _audit(a: argparse.Namespace, action: str, target: str, sha256: str | None = None, **details: Any) -> None:
    case = _case(a)
    if case is None:
        return
    try:
        case.audit.append(case.examiner, action, target, sha256=sha256, details=details)
    finally:
        case.close()


def cmd_unpack(a: argparse.Namespace) -> int:
    password = _password(a)  # before anything is read
    try:
        r = unpack_archive(a.archive, password, out_dir=a.out, sandbox=not a.unsafe_no_sandbox,
                           max_total=a.max_total, allow_indexing=a.allow_indexing, progress=_progress())
    except UnpackError as exc:
        _audit(a, "unpack_failed", os.path.abspath(a.archive), error=str(exc)[:300], code=exc.code,
               password_used=password is not None)
        if exc.code == "invalid-destination" and (token := getattr(a, "gui_result", None)):
            print("unpack-result: " + json.dumps({"token": token, "error": exc.code}, ensure_ascii=True))
        raise ValueError(printable(f"{exc.code}: {exc}" if exc.code else str(exc))) from exc
    _audit(a, "unpack", r.archive, r.archive_digests.sha256, manifest=r.manifest, out=r.out_dir,
           files=[{k: f.get(k) for k in ("path", "size", "sha256", "error")} for f in r.files][:1000],
           digest_scope=CONTAINER_FILE, file_digest_scope=OUTPUT_FILE,
           skipped=len(r.skipped), errors=r.errors[:20], password_used=password is not None)
    _print(a, r)
    return EXIT_OK


def _print(a: argparse.Namespace, r: UnpackResult) -> None:
    if token := getattr(a, "gui_result", None):
        result = {"token": token, "archive": r.archive, "out": r.out_dir, "manifest": r.manifest,
                  "partial": bool(r.errors or any(f["error"] for f in r.files)),
                  "files": [{"path": f["path"], "size": f["size"]} for f in r.files if f["path"] and not f["error"]]}
        print("unpack-result: " + json.dumps(result, ensure_ascii=True, separators=(",", ":")))
        return
    if a.json:
        print(json.dumps({"archive": r.archive, "format": r.format, "archive_sha256": r.archive_digests.sha256,
                          "archive_digest_scope": CONTAINER_FILE, "file_digest_scope": OUTPUT_FILE,
                          "out": r.out_dir, "manifest": r.manifest, "unpacked": r.unpacked, "files": r.files,
                          "skipped": r.skipped, "errors": r.errors}, indent=2, ensure_ascii=True))
        return
    for f in r.files:
        print(printable(f["path"] or "-"), f["size"], f.get("sha256", "-"),
              printable(f["error"] or "ok"), sep="\t")
    for s in r.skipped:
        print("skipped", printable(s["member"]), printable(s["reason"]), sep="\t")
    print(f"unpacked={len(r.unpacked)} out={printable(r.out_dir)} manifest={printable(r.manifest)}")
    print(f"archive_sha256={r.archive_digests.sha256} archive_digest_scope={CONTAINER_FILE} file_digest_scope={OUTPUT_FILE}")
    for e in r.errors:
        print(f"warning: {printable(e)}", file=sys.stderr)


def add_parser(sub: Any, parents: list[argparse.ArgumentParser]) -> None:
    up = sub.add_parser("unpack", parents=parents,
                        help="unpack an archived image (gzip, bzip2, xz, zstd, lz4, zip, tar) next to the archive")
    up.add_argument("archive")
    up.add_argument("--out", metavar="DIR", help="output folder (default: private adjacent folder on Linux/macOS, next to archive on Windows)")
    g = up.add_mutually_exclusive_group()
    g.add_argument("--password-env", metavar="VAR", help="archive password, read from $VAR")
    g.add_argument("--password-prompt", action="store_true", help="ask for the archive password (no echo)")
    up.add_argument("--max-total", type=int, default=0, metavar="BYTES",
                    help="stop after this many unpacked bytes (default: no limit; 1 GiB is always left free)")
    up.add_argument("--unsafe-no-sandbox", action="store_true",
                    help="DANGEROUS: decode the archive without Landlock/seccomp")
    up.add_argument("--json", action="store_true")
    up.add_argument("--gui-result", help=argparse.SUPPRESS)
    up.set_defaults(func=cmd_unpack)
