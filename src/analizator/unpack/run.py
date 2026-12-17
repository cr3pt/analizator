# FILE: src/analizator/unpack/run.py
"""unpack_archive (T-048): unpack an archive next to itself through the sandboxed worker.

The parent opens the archive read-only and serves its bytes; it hashes the archive in a thread
while the worker decodes it, and writes a manifest (<archive>.unpack.json, read-only) that ties
every unpacked file to the archive by MD5/SHA-1/SHA-256.
"""
import json
import os
import sys
import threading
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Any

from analizator import __version__
from analizator.hashing import Digests, hash_chunks
from analizator.imageio.archive import HEAD_BYTES, archive_format
from analizator.private_output import prepare_unpack, private_opener, unpack_folder
from analizator.unpack.code_roots import check_output
from analizator.unpack.names import single_name
from analizator.unpack.writer import UnpackWriter
from analizator.worker.limits import Limits

TASK = "analizator.worker.tasks.unpack"
LIMITS = Limits(memory_bytes=2 << 30, cpu_seconds=30 * 86_400, wall_seconds=30 * 86_400.0,
                max_artifacts=1 << 40)
PASSWORD_CODES = ("password-required", "wrong-password")


class UnpackError(RuntimeError):
    """code: 'password-required', 'wrong-password' or '' (any other failure)."""

    def __init__(self, message: str, code: str = "") -> None:
        super().__init__(message)
        self.code = code


@dataclass(slots=True)
class UnpackResult:
    archive: str
    format: str
    out_dir: str
    manifest: str
    archive_digests: Digests
    files: list[dict[str, Any]] = field(default_factory=list)
    skipped: list[dict[str, Any]] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)

    @property
    def unpacked(self) -> list[str]:
        """Absolute paths of the files written, in archive order."""
        return [os.path.join(self.out_dir, *f["path"].split("/")) for f in self.files if f["path"]]


def detect_format(path: str) -> str:
    with open(path, "rb") as fh:
        fmt = archive_format(fh.read(HEAD_BYTES))
    if fmt is None:
        raise UnpackError(f"{path} is not a recognised archive (gzip, bzip2, xz, zstd, lz4, zip, tar, 7z, RAR)")
    return fmt


def _manifest_path(archive: str) -> str:
    base, n = archive + ".unpack", 1
    cand = base + ".json"
    while os.path.lexists(cand):
        n += 1
        cand = f"{base}-{n}.json"
    return cand


def _hash_file(path: str) -> Digests:
    with open(path, "rb") as fh:
        return hash_chunks(iter(lambda: fh.read(8 << 20), b""))


def _hash_in_thread(path: str) -> tuple[threading.Thread, list[Any]]:
    box: list[Any] = []

    def work() -> None:
        try:
            box.append(_hash_file(path))
        except OSError as exc:
            box.append(exc)

    t = threading.Thread(target=work, name="unpack-hash", daemon=True)
    t.start()
    return t, box


def _worker_failure(res: Any) -> UnpackError:
    for e in res.errors:
        code = e.split(":", 1)[0]
        if code in PASSWORD_CODES:
            return UnpackError(e.split(":", 1)[1].strip(), code)
    tail = res.stderr_tail.strip().splitlines()[-1:] or [res.detail]
    why = "; ".join([*res.errors[-3:], *(tail if res.status != "failed" else [])])
    return UnpackError(f"unpack worker {res.status}: {why}"[:500])


def unpack_archive(path: str, password: str | None = None, *, out_dir: str | None = None,
                   sandbox: bool = True, max_total: int = 0, allow_indexing: bool = False,
                   progress: Callable[[int], None] | None = None) -> UnpackResult:
    """Unpack `path` into out_dir (default on macOS: adjacent .noindex folder). Raises UnpackError if the worker
    could not read the archive at all (password problems carry .code); member errors are recorded."""
    from analizator.imageio.blob import FileBlob
    from analizator.worker.evidence import EvidenceReadHandler
    from analizator.worker.supervisor import run_worker

    path = os.path.abspath(path)
    fmt = detect_format(path)
    out = os.path.abspath(out_dir or unpack_folder(path))
    check_output(out)
    out = prepare_unpack(path, out_dir, allow_indexing)
    if not os.path.isdir(out):
        raise UnpackError(f"{out} is not a folder")
    started = time.time()
    writer = UnpackWriter(out, single_name(os.path.basename(path)), max_total, progress)
    hasher, box = _hash_in_thread(path)
    blob = FileBlob(path)
    try:
        handler = EvidenceReadHandler(blob.size, lambda o, n: blob.pread(n, o))
        res = run_worker(TASK, LIMITS, handler, params={"format": fmt, "size": blob.size},
                         on_artifact=writer.feed, sandbox=sandbox, secret=password)
    finally:
        writer.close()
        blob.close()
        hasher.join()
    if res.status != "ok" and (not writer.files or _worker_failure(res).code):
        raise _worker_failure(res)  # password errors win: the members begun were dropped
    digests = box[0]
    if isinstance(digests, Exception):
        raise UnpackError(f"cannot hash {path}: {digests}")
    errors = list(res.errors) + ([] if res.status in ("ok", "failed") else [_worker_failure(res).args[0]])
    manifest_base = os.path.join(out, os.path.basename(path)) if sys.platform == "darwin" else path
    result = UnpackResult(path, fmt, out, _manifest_path(manifest_base), digests, writer.files, writer.skipped, errors)
    _write_manifest(result, password is not None, started)
    return result


def _write_manifest(r: UnpackResult, password_used: bool, started: float) -> None:
    stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    body = {"tool": "analizator unpack", "tool_version": __version__, "archive": r.archive,
            "format": r.format, "archive_size": r.archive_digests.size, "archive_md5": r.archive_digests.md5,
            "archive_sha1": r.archive_digests.sha1, "archive_sha256": r.archive_digests.sha256,
            "password_used": password_used, "out_dir": r.out_dir, "started": stamp(started),
            "finished": stamp(time.time()), "files": r.files, "skipped": r.skipped, "errors": r.errors}
    with open(r.manifest, "x", encoding="utf-8", opener=private_opener) as fh:
        json.dump(body, fh, indent=2, ensure_ascii=False)
    os.chmod(r.manifest, 0o400)
