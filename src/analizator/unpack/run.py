# FILE: src/analizator/unpack/run.py
"""unpack_archive (T-048): unpack an archive next to itself through the sandboxed worker.

The parent opens the archive read-only and serves its bytes; it hashes the archive in a thread
while the worker decodes it, and writes a manifest (<archive>.unpack.json, read-only) that ties
every unpacked file to the archive by MD5/SHA-1/SHA-256.
"""
import json
import os
import secrets
import stat
import time
from collections.abc import Callable, Iterator
from concurrent.futures import ThreadPoolExecutor
from contextlib import ExitStack, nullcontext
from dataclasses import dataclass, field
from typing import Any

from analizator import __version__
from analizator.hashing import CONTAINER_FILE, OUTPUT_FILE, Digests, hash_chunks
from analizator.imageio.archive import HEAD_BYTES, archive_format
from analizator.imageio.blob import FileBlob
from analizator.private_output import prepare_unpack, unpack_folder
from analizator.unpack.code_roots import check_output
from analizator.unpack.names import UnsafeName, single_name
from analizator.unpack.writer import UnpackWriter, open_output_directory
from analizator.worker.limits import Limits

TASK = "analizator.worker.tasks.unpack"
LIMITS = Limits(memory_bytes=2 << 30, cpu_seconds=30 * 86_400, wall_seconds=30 * 86_400.0,
                max_artifacts=1 << 40)
PASSWORD_CODES = ("password-required", "wrong-password")


class UnpackError(RuntimeError):
    """A failure with an optional machine-readable reason."""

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


def _detect_format(blob: FileBlob, path: str) -> str:
    fmt = archive_format(blob.pread(HEAD_BYTES, 0))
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


def _source_stamp(st: os.stat_result) -> tuple[int, ...]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _same_source_path(opened: os.stat_result, named: os.stat_result, *, windows: bool) -> bool:
    if not windows:
        return _source_stamp(opened) == _source_stamp(named)
    # On Windows, fstat().st_ctime can be change time while lstat().st_ctime
    # is creation time (CPython #157671). Compare equivalent path/handle fields.
    # The separate check on the original descriptor still requires stable change time.
    if not stat.S_ISREG(named.st_mode) or named.st_file_attributes & stat.FILE_ATTRIBUTE_REPARSE_POINT:
        return False

    def identity(info: os.stat_result) -> tuple[int, ...]:
        return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_birthtime_ns

    return identity(opened) == identity(named)


def _hash_file(blob: FileBlob) -> Digests:
    def chunks() -> Iterator[bytes]:
        offset = 0
        while offset < blob.size:
            data = blob.pread(min(8 << 20, blob.size - offset), offset)
            if not data:
                raise UnpackError("archive ended while hashing")
            offset += len(data)
            yield data

    return hash_chunks(chunks())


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
    with ExitStack() as guards:
        return _unpack_archive(path, password, out_dir, sandbox, max_total, allow_indexing, progress, guards)


def _unpack_archive(path: str, password: str | None, out_dir: str | None, sandbox: bool,
                    max_total: int, allow_indexing: bool, progress: Callable[[int], None] | None,
                    guards: ExitStack) -> UnpackResult:
    from analizator.worker.evidence import EvidenceReadHandler
    from analizator.worker.supervisor import run_worker

    path = os.path.abspath(path)
    try:
        blob = FileBlob(path, regular_only=True)
    except OSError as exc:
        raise UnpackError(f"cannot open archive {path}: {exc}") from exc
    try:
        source_stat = blob.stat()
        before = _source_stamp(source_stat)
        fmt = _detect_format(blob, path)
        proposed = os.path.abspath(out_dir or unpack_folder(path))
        if os.name == "posix":
            # Canonicalize trusted aliases in the parent (e.g. /var on macOS), not the final entry.
            parent, name = os.path.split(proposed)
            proposed = os.path.join(os.path.realpath(parent), name)
        try:
            check_output(proposed)
        except (ValueError, OSError) as exc:
            raise UnpackError(str(exc), "invalid-destination") from exc
        prepare_unpack(path, proposed if out_dir else None, allow_indexing)
        out = proposed
        if not os.path.isdir(out):
            raise UnpackError(f"{out} is not a folder", "invalid-destination")
        started = time.time()
        windows_root = None
        if os.name == "nt":
            from analizator.unpack.windows_output import pin_output

            # Reuse the same handle between extraction and manifest publication.
            try:
                windows_root = guards.enter_context(pin_output(out))
            except (UnsafeName, OSError) as exc:
                raise UnpackError(f"unsafe unpack destination: {exc}", "invalid-destination") from exc
        try:
            writer = UnpackWriter(out, single_name(os.path.basename(path)), max_total, progress,
                                  windows_root=windows_root)
        except (UnsafeName, OSError) as exc:
            raise UnpackError(f"unsafe unpack destination: {exc}") from exc
        with ThreadPoolExecutor(max_workers=1, thread_name_prefix="unpack-hash") as pool:
            hasher = pool.submit(_hash_file, blob)
            try:
                handler = EvidenceReadHandler(blob.size, lambda o, n: blob.pread(n, o))
                res = run_worker(TASK, LIMITS, handler, params={"format": fmt, "size": blob.size},
                                 on_artifact=writer.feed, sandbox=sandbox, secret=password)
            finally:
                writer.close()
            if res.status != "ok" and (not writer.files or _worker_failure(res).code):
                raise _worker_failure(res)
            try:
                digests = hasher.result()
                if (before != _source_stamp(blob.stat()) or
                        not _same_source_path(source_stat, os.stat(path, follow_symlinks=False),
                                              windows=os.name == "nt")):
                    raise UnpackError("archive changed during unpacking; manifest not written")
            except OSError as exc:
                raise UnpackError(f"cannot verify archive {path}: {exc}") from exc
    finally:
        blob.close()
    errors = list(res.errors) + ([] if res.status in ("ok", "failed") else [_worker_failure(res).args[0]])
    manifest_base = os.path.join(out, os.path.basename(path))
    result = UnpackResult(path, fmt, out, _manifest_path(manifest_base), digests, writer.files, writer.skipped, errors)
    _write_manifest(result, password is not None, started, windows_root=windows_root)
    return result


def _write_manifest(r: UnpackResult, password_used: bool, started: float, *, windows_root: int | None = None) -> None:
    stamp = lambda t: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(t))  # noqa: E731
    body = {"tool": "analizator unpack", "tool_version": __version__, "archive": r.archive,
            "format": r.format, "archive_size": r.archive_digests.size, "archive_md5": r.archive_digests.md5,
            "archive_sha1": r.archive_digests.sha1, "archive_sha256": r.archive_digests.sha256,
            "archive_digest_scope": CONTAINER_FILE, "file_digest_scope": OUTPUT_FILE,
            "password_used": password_used, "out_dir": r.out_dir, "started": stamp(started),
            "finished": stamp(time.time()),
            "status": "partial" if r.errors or any(f["error"] for f in r.files) else "complete",
            "files": r.files, "skipped": r.skipped, "errors": r.errors}
    if os.name == "posix":
        root = open_output_directory(r.out_dir)
        temporary = ".unpack-" + secrets.token_hex(16) + ".tmp"
        try:
            fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                         0o600, dir_fd=root)
            try:
                with os.fdopen(fd, "w", encoding="utf-8") as fh:
                    json.dump(body, fh, indent=2, ensure_ascii=False)
                    fh.flush()
                    os.fchmod(fh.fileno(), 0o400)
                    os.fsync(fh.fileno())
                # A hard link publishes the complete file without replacing an existing manifest.
                os.link(temporary, os.path.basename(r.manifest), src_dir_fd=root, dst_dir_fd=root,
                        follow_symlinks=False)
            finally:
                os.unlink(temporary, dir_fd=root)
            os.fsync(root)
        finally:
            os.close(root)
    elif os.name == "nt":
        from analizator.unpack.windows_output import pin_output, stage_output

        # The destination of the manifest is the same guarded root as the extracted data.
        with (pin_output(r.out_dir) if windows_root is None else nullcontext(windows_root)) as root, \
                stage_output(root, (os.path.basename(r.manifest),)) as staged:
            with os.fdopen(os.dup(staged.fd), "w", encoding="utf-8") as fh:
                json.dump(body, fh, indent=2, ensure_ascii=False)
            staged.commit()
    else:
        raise UnpackError("unsupported platform for secure manifest output")
