# FILE: src/analizator/recover.py
"""Deleted-file recovery (T-033a).

Worker side: recover_messages() reads the content of deleted (unallocated) file entries whose
metadata was not reused and streams it as `worker.fs/recover_data` messages (<= CHUNK bytes each;
the last message of a file has last=True plus metadata or an error).
Parent side: RecoveryWriter validates the stream (the worker is untrusted) and writes each file
as <out>/<seq>.bin, mode 0400, never overwriting, hashing on the fly. Output names never come
from the evidence and always end in .bin, so nothing is opened by an associated application.
"""
import base64
import binascii
import hashlib
import os
from collections.abc import Callable, Iterable, Iterator
from functools import partial
from typing import Any

from analizator.contracts.types import Artifact, FileEntry

META_MODULE = "worker.fs"
KIND = "recover_data"
CHUNK = 512 << 10
MAX_FILES = 100_000


def _msg(seq: int, e: FileEntry, **data: Any) -> Artifact:
    return Artifact(META_MODULE, KIND, e.path, None, {"seq": seq, "inode": e.inode, **data})


def recover_messages(fs: Any, entries: Iterable[FileEntry], max_size: int, errors: list[str]) -> Iterator[Artifact]:
    if not hasattr(fs, "deleted_size"):
        errors.append(f"recovery is not supported on {getattr(fs, 'fs_type', 'this filesystem')}")
        return
    seq = 0
    for e in entries:
        if e.allocated or e.kind != "file" or e.inode <= 0 or e.size <= 0:
            continue
        if seq >= MAX_FILES:
            errors.append(f"recover: limit of {MAX_FILES} files reached")
            return
        seq += 1
        size = fs.deleted_size(e.inode)
        if size is None or size > max_size:
            reason = "metadata reused" if size is None else f"larger than {max_size} bytes"
            yield _msg(seq, e, offset=0, b64="", last=True, error=reason)
            continue
        if getattr(fs, "fs_type", None) == "ntfs":
            from analizator.fs.tsk_alloc import check_deleted_ntfs

            try:
                check_deleted_ntfs(fs, e.inode, size)
            except (OSError, ValueError, OverflowError) as exc:
                yield _msg(seq, e, offset=0, b64="", last=True, error=f"NTFS recovery skipped: {exc}"[:300])
                continue
        yield from _file(seq, e, size, partial(fs.read_inode, e.inode))


def export_messages(fs: Any, entries: Iterable[FileEntry], max_size: int, errors: list[str]) -> Iterator[Artifact]:
    """Allocated files and explicitly included named NTFS streams, read by path."""
    from analizator.fs.tsk import ntfs_stream_parts

    ntfs = getattr(fs, "fs_type", None) == "ntfs"
    seq = 0
    for e in entries:
        if not e.allocated or e.kind != "file":
            continue
        if seq >= MAX_FILES:
            errors.append(f"export: limit of {MAX_FILES} files reached")
            return
        seq += 1
        stream = ntfs_stream_parts(e.path) if ntfs else None
        meta = {"stream_name": stream[1]} if stream else {}
        if e.size > max_size:
            yield _msg(seq, e, offset=0, b64="", last=True, error=f"larger than {max_size} bytes", **meta)
            continue
        yield from _file(seq, e, e.size, partial(fs.read, e.path), **meta)


def _file(seq: int, e: FileEntry, size: int, read: Callable[[int, int], bytes],
          **meta: str) -> Iterator[Artifact]:
    off = 0
    try:
        while off < size:
            data = read(off, min(CHUNK, size - off))
            if not data:
                break
            yield _msg(seq, e, offset=off, b64=base64.b64encode(data).decode("ascii"), last=False, **meta)
            off += len(data)
    except (OSError, ValueError) as exc:
        yield _msg(seq, e, offset=off, b64="", last=True, error=f"read failed at {off}: {exc}"[:300], **meta)
        return
    yield _msg(seq, e, offset=off, b64="", last=True, size=size, mtime_ns=e.mtime_ns, ctime_ns=e.ctime_ns,
               btime_ns=e.btime_ns, atime_ns=e.atime_ns,
               error=None if off == size else f"short read: {off} of {size} bytes", **meta)


class RecoveryError(ValueError):
    pass


TIME_KEYS = ("mtime_ns", "atime_ns", "ctime_ns", "btime_ns")
Namer = Callable[[int, str], str]


def seq_name(seq: int, path: str) -> str:
    return f"{seq:06d}.bin"


class RecoveryWriter:
    """namer: output name relative to out_dir for (seq, evidence path); default <seq>.bin.
    keep_empty: keep zero-byte files (export), recovery drops them."""

    def __init__(self, out_dir: str, max_size: int, max_total: int, namer: Namer = seq_name,
                 keep_empty: bool = False) -> None:
        os.makedirs(out_dir, mode=0o700, exist_ok=False)
        self.out_dir, self.max_size, self.max_total = out_dir, max_size, max_total
        self._namer, self._keep_empty = namer, keep_empty
        self.total = 0
        self.records: list[dict[str, Any]] = []
        self._cur: dict[str, Any] | None = None

    def _open(self, seq: int, a: Artifact) -> dict[str, Any]:
        if self.records and seq <= self.records[-1]["seq"]:
            raise RecoveryError(f"recover stream out of order at {seq}")
        stream = a.data.get("stream_name")
        stream_meta = {}
        if stream is not None:
            base, sep, name = a.source_path.rpartition(":")
            if (not isinstance(stream, str) or not 0 < len(stream) <= 1024 or
                    not sep or name != stream or "/" in stream or not base.startswith("/") or base.endswith("/")):
                raise RecoveryError("malformed NTFS stream metadata")
            # No evidence-controlled name on the host, even with --keep-names.
            name = f"streams/{seq_name(seq, '')}"
            stream_meta = {"stream_name": stream, "source_file": base}
        else:
            name = self._namer(seq, a.source_path)
        if os.path.dirname(name):
            os.makedirs(os.path.join(self.out_dir, os.path.dirname(name)), mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(self.out_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        return {"seq": seq, "inode": a.data.get("inode"), "path": a.source_path, "file": name, "fd": fd,
                "written": 0, "h": [hashlib.md5(), hashlib.sha1(), hashlib.sha256()], **stream_meta}

    def feed(self, a: Artifact) -> dict[str, Any] | None:
        """Consume one message; returns the finished record after the last chunk of a file."""
        d = a.data
        seq, off, b64 = d.get("seq"), d.get("offset"), d.get("b64")
        if type(seq) is not int or type(off) is not int or not isinstance(b64, str):
            raise RecoveryError("malformed recover message")
        cur = self._cur
        if cur is None or cur["seq"] != seq:
            if cur is not None:
                raise RecoveryError(f"file {cur['seq']} not finished")
            cur = self._cur = self._open(seq, a)
        if (off != cur["written"] or a.source_path != cur["path"]
                or d.get("stream_name") != cur.get("stream_name")):
            raise RecoveryError(f"recover stream inconsistent at file {seq}")
        try:
            data = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise RecoveryError(f"bad chunk data: {exc}") from exc
        self._write(cur, data)
        return self._finish(cur, d) if d.get("last") is True else None

    def _write(self, cur: dict[str, Any], data: bytes) -> None:
        if len(data) > CHUNK or cur["written"] + len(data) > self.max_size:
            raise RecoveryError(f"file {cur['seq']} exceeds the size limit")
        if self.total + len(data) > self.max_total:
            raise RecoveryError(f"total recovered size would exceed {self.max_total} bytes")
        pending = memoryview(data)
        while pending:
            n = os.write(cur["fd"], pending)
            if not 0 < n <= len(pending):
                raise OSError("could not write recovery data")
            for h in cur["h"]:
                h.update(pending[:n])
            cur["written"] += n
            self.total += n
            pending = pending[n:]

    def _finish(self, cur: dict[str, Any], d: dict[str, Any]) -> dict[str, Any]:
        os.close(cur.pop("fd"))
        md5, sha1, sha256 = (h.hexdigest() for h in cur.pop("h"))
        size = cur.pop("written")
        path = os.path.join(self.out_dir, cur["file"])
        err = d.get("error")
        if size or (self._keep_empty and not ("stream_name" in cur and err)):
            os.chmod(path, 0o400)
        else:
            os.remove(path)
            cur["file"] = None
        rec = {**cur, "size": size, "md5": md5, "sha1": sha1, "sha256": sha256,
               "error": str(err)[:300] if err else None,
               **{k: d.get(k) if type(d.get(k)) is int else None for k in TIME_KEYS}}
        self.records.append(rec)
        self._cur = None
        return rec

    def close(self) -> None:
        """Abort an unfinished file (worker died mid-stream): keep what was written, marked."""
        if self._cur is not None:
            self._finish(self._cur, {"error": "stream ended before the last chunk"})
