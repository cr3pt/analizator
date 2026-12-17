# FILE: src/analizator/acquire_logical.py
"""Logical acquisition of a directory tree into a PAX tar plus a hashed JSONL manifest (T-013d).

For volumes that cannot be imaged physically (e.g. an unlocked APFS volume on Apple Silicon via
Share Disk). Files are opened read-only, without following symlinks and with O_NOATIME where the
OS allows it (manifest atimes are taken before reading; files read on a writable mount without
O_NOATIME, e.g. on macOS, are counted in atime_unprotected); FIFOs, sockets and devices are recorded but never opened. Extended attributes are
stored as SCHILY.xattr.* PAX records (values) and in the manifest (names and sizes).
"""
import hashlib
import json
import os
import stat
import tarfile
import time
from collections.abc import Callable, Iterator
from dataclasses import dataclass, field
from typing import Any, BinaryIO

from analizator.private_output import private_opener
from analizator.worker.gate import require_worker_sandbox

CHUNK = 1 << 20
MAX_XATTR = 1 << 20
_NOATIME = getattr(os, "O_NOATIME", 0)


@dataclass(slots=True)
class LogicalResult:
    source: str
    output: str
    manifest: str
    files: int = 0
    bytes: int = 0
    skipped: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    tar_sha256: str = ""
    manifest_sha256: str = ""
    started_ns: int = 0
    finished_ns: int = 0
    atime_unprotected: int = 0  # files read without O_NOATIME on a writable mount (atime may have changed)


def _xattrs(path: str) -> dict[str, bytes]:
    from analizator.host_xattr import read_xattrs

    return read_xattrs(path, MAX_XATTR)  # macOS too (os.listxattr is Linux-only)


def _times(st: os.stat_result) -> dict[str, int | None]:
    birth = getattr(st, "st_birthtime", None)  # macOS/BSD (and Linux with statx in newer Pythons)
    return {"mtime_ns": st.st_mtime_ns, "atime_ns": st.st_atime_ns, "ctime_ns": st.st_ctime_ns,
            "btime_ns": round(birth * 1e9) if birth is not None else None}


def _open_ro(path: str) -> tuple[int, bool]:
    """Open read-only; the flag says whether atime is protected (O_NOATIME applied)."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    if _NOATIME:
        try:
            return os.open(path, flags | _NOATIME), True
        except PermissionError:
            pass  # O_NOATIME needs file ownership or CAP_FOWNER
    return os.open(path, flags), False


def _read_only_mount(fd: int) -> bool:
    try:
        return bool(os.fstatvfs(fd).f_flag & getattr(os, "ST_RDONLY", 1))
    except OSError:
        return False


class _HashingReader:
    def __init__(self, fd: int) -> None:
        self.fd, self.size = fd, 0
        self.h = [hashlib.md5(), hashlib.sha1(), hashlib.sha256()]

    def read(self, n: int = CHUNK) -> bytes:
        data = os.read(self.fd, n if n > 0 else CHUNK)
        for h in self.h:
            h.update(data)
        self.size += len(data)
        return data


def walk(root: str, errors: list[str]) -> Iterator[tuple[str, str]]:
    """(absolute path, archive name) depth-first, sorted, never following symlinks."""
    stack = [(root, ".")]
    while stack:
        path, rel = stack.pop()
        yield path, rel
        try:
            if rel != "." and not stat.S_ISDIR(os.lstat(path).st_mode):
                continue
            with os.scandir(path) as it:
                names = sorted(e.name for e in it)
        except OSError as exc:
            errors.append(f"{rel}: cannot list directory: {exc}")
            continue
        stack.extend((os.path.join(path, n), f"{rel}/{n}" if rel != "." else n) for n in reversed(names))


def _member(tar: tarfile.TarFile, path: str, rel: str, st: os.stat_result, res: LogicalResult) -> dict[str, Any]:
    rec: dict[str, Any] = {"path": rel, "mode": stat.filemode(st.st_mode), "uid": st.st_uid, "gid": st.st_gid,
                           "size": st.st_size, **_times(st)}
    try:
        xa = _xattrs(path)
    except OSError as exc:
        xa, rec["xattr_error"] = {}, str(exc)
    rec["xattrs"] = {k: len(v) for k, v in xa.items()}
    info = tar.gettarinfo(path, rel)
    info.pax_headers = {f"SCHILY.xattr.{k}": v.decode("utf-8", "surrogateescape") for k, v in xa.items()}
    info.pax_headers["analizator.btime_ns"] = str(rec["btime_ns"] or "")
    if stat.S_ISREG(st.st_mode):
        fd, noatime = _open_ro(path)
        try:
            if os.fstat(fd).st_ino != st.st_ino:
                raise OSError("file replaced during acquisition")
            if not noatime and not _read_only_mount(fd):
                res.atime_unprotected += 1  # macOS has no O_NOATIME: mount the source read-only
            r = _HashingReader(fd)
            tar.addfile(info, r)  # type: ignore[arg-type]
        finally:
            os.close(fd)
        rec.update(md5=r.h[0].hexdigest(), sha1=r.h[1].hexdigest(), sha256=r.h[2].hexdigest())
        res.files += 1
        res.bytes += r.size
    elif stat.S_ISDIR(st.st_mode) or stat.S_ISLNK(st.st_mode):
        if stat.S_ISLNK(st.st_mode):
            rec["link_target"] = os.readlink(path)
        tar.addfile(info)
    else:
        rec["skipped"] = "special file (not opened)"
        res.skipped.append(rel)
    return rec


def _write(source: str, raw: BinaryIO, man: Any, res: LogicalResult,
           progress: Callable[[str], None] | None) -> None:
    with tarfile.open(fileobj=raw, mode="w", format=tarfile.PAX_FORMAT) as tar:
        for path, rel in walk(source, res.errors):
            try:
                rec = _member(tar, path, rel, os.lstat(path), res)
            except OSError as exc:
                if raw.tell() != tar.offset:  # failed inside a member: the archive is no longer valid
                    raise
                rec = {"path": rel, "error": str(exc)[:500]}
                res.errors.append(f"{rel}: {exc}")
            man.write(json.dumps(rec, sort_keys=True) + "\n")
            if progress:
                progress(rel)


def collect(source: str, output: str, progress: Callable[[str], None] | None = None) -> LogicalResult:
    require_worker_sandbox()
    if not os.path.isdir(source) or os.path.islink(source):
        raise ValueError("source must be a directory (not a symlink)")
    src, out = os.path.realpath(source), os.path.realpath(os.path.dirname(os.path.abspath(output)))
    if os.path.commonpath([src, out]) == src:
        raise ValueError("refusing to write the output inside the source tree")
    manifest = output + ".manifest.jsonl"
    res = LogicalResult(source, output, manifest, started_ns=time.time_ns())
    with open(output, "xb", opener=private_opener) as raw, open(manifest, "x", encoding="utf-8", opener=private_opener) as man:
        try:
            _write(source, raw, man, res, progress)
            raw.flush()
            os.fsync(raw.fileno())
        except BaseException:
            raw.close()
            man.close()
            for name in (output, manifest):
                os.replace(name, name + ".incomplete")
            raise
    for name in (output, manifest):
        os.chmod(name, 0o400)
    res.tar_sha256, res.manifest_sha256 = _sha256(output), _sha256(manifest)
    res.finished_ns = time.time_ns()
    return res


def _sha256(path: str) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(CHUNK), b""):
            h.update(chunk)
    return h.hexdigest()
