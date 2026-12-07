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
from collections.abc import Iterable, Iterator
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
        yield from _file(fs, seq, e, size)


def _file(fs: Any, seq: int, e: FileEntry, size: int) -> Iterator[Artifact]:
    off = 0
    try:
        while off < size:
            data = fs.read_inode(e.inode, off, min(CHUNK, size - off))
            if not data:
                break
            yield _msg(seq, e, offset=off, b64=base64.b64encode(data).decode("ascii"), last=False)
            off += len(data)
    except (OSError, ValueError) as exc:
        yield _msg(seq, e, offset=off, b64="", last=True, error=f"read failed at {off}: {exc}"[:300])
        return
    yield _msg(seq, e, offset=off, b64="", last=True, size=size, mtime_ns=e.mtime_ns, ctime_ns=e.ctime_ns,
               btime_ns=e.btime_ns, error=None if off == size else f"short read: {off} of {size} bytes")


class RecoveryError(ValueError):
    pass


class RecoveryWriter:
    def __init__(self, out_dir: str, max_size: int, max_total: int) -> None:
        os.makedirs(out_dir, mode=0o700, exist_ok=False)
        self.out_dir, self.max_size, self.max_total = out_dir, max_size, max_total
        self.total = 0
        self.records: list[dict[str, Any]] = []
        self._cur: dict[str, Any] | None = None

    def _open(self, seq: int, a: Artifact) -> dict[str, Any]:
        if self.records and seq <= self.records[-1]["seq"]:
            raise RecoveryError(f"recover stream out of order at {seq}")
        name = f"{seq:06d}.bin"
        fd = os.open(os.path.join(self.out_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        return {"seq": seq, "inode": a.data.get("inode"), "path": a.source_path, "file": name, "fd": fd,
                "written": 0, "h": [hashlib.md5(), hashlib.sha1(), hashlib.sha256()]}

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
        if off != cur["written"] or a.source_path != cur["path"]:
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
        os.write(cur["fd"], data)
        for h in cur["h"]:
            h.update(data)
        cur["written"] += len(data)
        self.total += len(data)

    def _finish(self, cur: dict[str, Any], d: dict[str, Any]) -> dict[str, Any]:
        os.close(cur.pop("fd"))
        md5, sha1, sha256 = (h.hexdigest() for h in cur.pop("h"))
        size = cur.pop("written")
        path = os.path.join(self.out_dir, cur["file"])
        if size:
            os.chmod(path, 0o400)
        else:
            os.remove(path)
            cur["file"] = None
        err = d.get("error")
        rec = {**cur, "size": size, "md5": md5, "sha1": sha1, "sha256": sha256,
               "error": str(err)[:300] if err else None,
               **{k: d.get(k) if type(d.get(k)) is int else None for k in ("mtime_ns", "ctime_ns", "btime_ns")}}
        self.records.append(rec)
        self._cur = None
        return rec

    def close(self) -> None:
        """Abort an unfinished file (worker died mid-stream): keep what was written, marked."""
        if self._cur is not None:
            self._finish(self._cur, {"error": "stream ended before the last chunk"})
