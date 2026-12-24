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
from analizator.fs.export_xattr import MAX_XATTR_EXPORT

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


def export_messages(fs: Any, entries: Iterable[FileEntry], max_size: int, errors: list[str], *,
                    include_xattrs: bool = False) -> Iterator[Artifact]:
    """Export allocated files, requested ADS and a loss-aware copy of requested xattrs."""
    from analizator.fs.tsk import ntfs_stream_parts

    fs_type = getattr(fs, "fs_type", "unknown")
    xattrs = include_xattrs and fs_type in ("ext2", "ext3", "ext4", "apfs", "hfs")
    if include_xattrs and not xattrs:
        errors.append(f"xattr export is not supported on {fs_type}")
    seq = 0
    for e in entries:
        if not e.allocated or e.kind not in ("file", "dir"):
            continue
        stream = ntfs_stream_parts(e.path) if fs_type == "ntfs" else None
        if e.kind == "file":
            if seq >= MAX_FILES:
                errors.append(f"export: limit of {MAX_FILES} records reached")
                return
            seq += 1
            meta = {"stream_name": stream[1], "stream_size": e.size} if stream else {}
            if e.size > max_size:
                yield _msg(seq, e, offset=0, b64="", last=True, error=f"larger than {max_size} bytes", **meta)
            else:
                yield from _file(seq, e, e.size, partial(fs.read, e.path), **meta)
        if xattrs:
            try:
                for attr in fs.export_xattrs(e, min(max_size, MAX_XATTR_EXPORT)):
                    if seq >= MAX_FILES:
                        errors.append(f"export: limit of {MAX_FILES} records reached")
                        return
                    seq += 1
                    meta_x = {"xattr_name": attr.name, "xattr_size": attr.size}
                    if attr.value is None:
                        yield _msg(seq, e, offset=0, b64="", last=True,
                                   error=attr.error or "xattr unreadable", **meta_x)
                    else:
                        yield from _file(seq, e, attr.size, partial(_slice, attr.value), **meta_x)
            except (OSError, ValueError, RuntimeError) as exc:
                errors.append(f"could not list xattrs of {e.path}: {exc}"[:300])


def _slice(value: bytes, offset: int, length: int) -> bytes:
    return value[offset:offset + length]


def _file(seq: int, e: FileEntry, size: int, read: Callable[[int, int], bytes],
          **meta: str | int) -> Iterator[Artifact]:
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


def link_export_sources(records: list[dict[str, Any]]) -> None:
    """Link metadata to a unique owner row in this export, not by basename or output filename."""
    owners: dict[tuple[str, int], int | None] = {}
    for rec in records:
        inode = rec["inode"]
        if "source_entry" in rec or type(inode) is not int or inode <= 0:
            continue
        key = (rec["path"], inode)
        owners[key] = None if key in owners else rec["seq"]
    for rec in records:
        if source := rec.get("source_entry"):
            rec["source_record_seq"] = owners.get((source["path"], source["inode"]))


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
        stream_size = a.data.get("stream_size")
        xattr = a.data.get("xattr_name")
        inode = a.data.get("inode")
        if (stream is not None or xattr is not None) and (type(inode) is not int or not 0 < inode < 1 << 64):
            raise RecoveryError("missing or invalid source inode for metadata export")
        if stream is None and stream_size is not None:
            raise RecoveryError("stream size without a name")
        meta: dict[str, Any] = {}
        if xattr is not None:
            size = a.data.get("xattr_size")
            if (stream is not None or not isinstance(xattr, str) or not 0 < len(xattr) <= 1024
                    or type(size) is not int or size < 0 or not a.source_path.startswith("/")):
                raise RecoveryError("malformed xattr metadata")
            name = f"xattrs/{seq_name(seq, '')}"
            meta = {"xattr_name": xattr, "xattr_size": size,
                    "source_entry": {"path": a.source_path, "inode": inode}}
        elif a.data.get("xattr_size") is not None:
            raise RecoveryError("xattr size without a name")
        elif stream is not None:
            base, sep, name = a.source_path.rpartition(":")
            if (not isinstance(stream, str) or not 0 < len(stream) <= 1024
                    or type(stream_size) is not int or stream_size < 0
                    or not sep or name != stream or "/" in stream or not base.startswith("/") or base.endswith("/")):
                raise RecoveryError("malformed NTFS stream metadata")
            # No evidence-controlled name on the host, even with --keep-names.
            name = f"streams/{seq_name(seq, '')}"
            meta = {"stream_name": stream, "stream_size": stream_size, "source_file": base,
                    "source_entry": {"path": base, "inode": inode}}
        else:
            name = self._namer(seq, a.source_path)
        if os.path.dirname(name):
            os.makedirs(os.path.join(self.out_dir, os.path.dirname(name)), mode=0o700, exist_ok=True)
        fd = os.open(os.path.join(self.out_dir, name), os.O_WRONLY | os.O_CREAT | os.O_EXCL
                     | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0), 0o600)
        return {"seq": seq, "inode": inode, "path": a.source_path, "file": name, "fd": fd,
                "written": 0, "h": [hashlib.md5(), hashlib.sha1(), hashlib.sha256()], **meta}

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
                or any(d.get(k) != cur.get(k) for k in ("stream_name", "stream_size", "xattr_name", "xattr_size"))
                or ("source_entry" in cur and
                    (type(d.get("inode")) is not int or d["inode"] != cur["inode"]))):
            raise RecoveryError(f"recover stream inconsistent at file {seq}")
        try:
            data = base64.b64decode(b64, validate=True)
        except (binascii.Error, ValueError) as exc:
            raise RecoveryError(f"bad chunk data: {exc}") from exc
        self._write(cur, data)
        return self._finish(cur, d) if d.get("last") is True else None

    def _write(self, cur: dict[str, Any], data: bytes) -> None:

        limit = self.max_size
        if "xattr_size" in cur:
            limit = min(limit, cur["xattr_size"], MAX_XATTR_EXPORT)
        if "stream_size" in cur:
            limit = min(limit, cur["stream_size"])
        if len(data) > CHUNK or cur["written"] + len(data) > limit:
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
        metadata = "source_entry" in cur
        if metadata:
            declared = cur.get("xattr_size", cur.get("stream_size"))
            if size != declared and not err:
                err = f"short metadata export: {size} of {declared} bytes"
            cur["read_status"] = ("partial" if size else "unavailable") if err else "complete"
        if size or (self._keep_empty and not (err and metadata)):
            os.chmod(path, 0o400)
        else:
            os.remove(path)
            cur["file"] = None
        saved = cur["file"] is not None or not metadata
        rec = {**cur, "size": size, "md5": md5 if saved else None,
               "sha1": sha1 if saved else None, "sha256": sha256 if saved else None,
               "error": str(err)[:300] if err else None,
               **{k: d.get(k) if type(d.get(k)) is int else None for k in TIME_KEYS}}
        self.records.append(rec)
        self._cur = None
        return rec

    def close(self) -> None:
        """Abort an unfinished file (worker died mid-stream): keep what was written, marked."""
        if self._cur is not None:
            self._finish(self._cur, {"error": "stream ended before the last chunk"})
