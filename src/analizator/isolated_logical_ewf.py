"""Supervisor for isolated logical EWF file trees and byte streams."""
from __future__ import annotations

import base64
import os
import stat
from contextlib import ExitStack
from pathlib import Path
from typing import Any

from analizator.contracts.types import Artifact
from analizator.hashing import Digests
from analizator.imageio.blob import FileBlob
from analizator.imageio.ewf import LOGICAL
from analizator.imageio.logical_ewf import (
    MAX_DEPTH,
    MAX_ENTRIES,
    MAX_NAME,
    MAX_NAMES,
    MAX_RANGE,
    Entry,
)
from analizator.ipc.messages import MAX_ID, MAX_READ, ProtocolError, ReadRequest
from analizator.worker.gate import require_worker_sandbox
from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker
from analizator.worker.tasks.logical_ewf import MAX_SEGMENTS, TASK

_STORAGE = frozenset({"stream", "empty_stream", "unavailable", "no_stream"})
_READABLE = frozenset({"stream", "empty_stream"})


def _identity(s: os.stat_result) -> tuple[int, ...]:
    return s.st_dev, s.st_ino, s.st_size, s.st_mtime_ns, s.st_ctime_ns


def _member(p: Path) -> os.stat_result:
    info = p.lstat()
    if not stat.S_ISREG(info.st_mode) or p.is_symlink() or p.is_junction():
        raise ValueError("logical EWF segment is not a regular file")
    return info


def _segment_paths(p: Path) -> list[Path]:
    """Discover names only. Native libewf never reads evidence in the supervisor."""
    suffix = p.suffix
    if suffix.casefold() not in (".l01", ".lx01"):
        raise ValueError("open the first logical EWF segment")
    prefix = suffix[:-2]
    variants = (prefix, prefix.lower(), prefix.upper(), prefix[:2].upper() + prefix[2:].lower())
    names = [p]
    for number in range(2, MAX_SEGMENTS + 2):
        digits = (f"{number:02d}" if number < 100
                  else chr(65 + (number - 100) // 26) + chr(65 + (number - 100) % 26))
        candidates = set()
        for v in set(variants):
            for d in {digits, digits.lower()}:
                item = p.with_name(p.stem + v + d)
                try:
                    item.lstat()
                except FileNotFoundError:
                    continue
                candidates.add(item)
        if not candidates:
            break
        if number > MAX_SEGMENTS or len(candidates) != 1:
            raise ValueError("too many or ambiguous logical EWF segment names")
        names.append(candidates.pop())
    return names


class _Segments:
    def __init__(self, path: str) -> None:
        p = Path(os.path.abspath(path))
        names = _segment_paths(p)
        self.stack = ExitStack()
        self.parts: list[FileBlob] = []
        self.before: list[tuple[int, ...]] = []
        try:
            for name in names:
                if name.parent != p.parent or name.stem != p.stem:
                    raise ValueError("unexpected logical EWF segment path")
                ident = _identity(_member(name))
                blob = FileBlob(str(name), regular_only=True)
                self.stack.callback(blob.close)
                if _identity(blob.stat()) != ident:
                    raise OSError("logical EWF segment changed while opening")
                self.parts.append(blob)
                self.before.append(ident)
            magic = self.parts[0].pread(8, 0)
            if magic not in LOGICAL:
                raise ValueError("not a logical EWF image")
            self.label = "L01" if magic == LOGICAL[0] else "Lx01"
        except BaseException:
            self.close()
            raise

    def stat(self, index: int) -> int | None:
        return self.parts[index].size if 0 <= index < len(self.parts) else None

    def __call__(self, req: ReadRequest) -> bytes:
        if not 0 <= req.file < len(self.parts) or not 0 <= req.length <= MAX_READ:
            raise OSError("invalid logical EWF segment request")
        part = self.parts[req.file]
        n = min(req.length, max(0, part.size - req.offset))
        data = part.pread(n, req.offset) if n else b""
        if len(data) != n:
            raise OSError("short logical EWF segment read")
        return data

    def check(self) -> None:
        for part, ident in zip(self.parts, self.before, strict=True):
            if ident != _identity(part.stat()) or ident != _identity(_member(Path(part.name))):
                raise OSError("logical EWF segment changed during analysis")

    def close(self) -> None:
        self.stack.close()


class IsolatedLogicalEwf:
    def __init__(self, path: str) -> None:
        require_worker_sandbox()
        self._segments = _Segments(path)
        self.label = self._segments.label
        self._entries: dict[tuple[int, ...], Entry] = {}
        try:
            self._tree()
        except BaseException:
            self.close()
            raise

    def _execute(self, options: dict[str, Any], max_artifacts: int, receive: Any = None) -> Any:
        self._segments.check()
        result = run_worker(TASK, Limits(max_artifacts=max_artifacts), self._segments,
                            params={**options, "segments": len(self._segments.parts)},
                            sandbox=True, on_artifact=receive)
        self._segments.check()
        if result.status != "ok" or result.errors:
            raise OSError(f"logical EWF operation failed ({result.status})")
        return result

    def _tree(self) -> None:
        complete = False
        label_bytes = 0
        children: dict[tuple[int, ...], int] = {}

        def receive(a: Artifact) -> None:
            nonlocal complete, label_bytes
            d = a.data
            if complete or a.module != TASK or a.source_path != "/" or a.timestamp_ns is not None or a.attack:
                raise ProtocolError("unexpected logical EWF worker message")
            if a.kind == "total" and set(d) == {"count"} and type(d["count"]) is int and d["count"] == len(self._entries):
                complete = True
                return
            if a.kind != "item" or set(d) != {"index", "name", "children", "size", "storage"}:
                raise ProtocolError("invalid logical EWF item")
            index, name, count, size, storage = (d[k] for k in ("index", "name", "children", "size", "storage"))
            if (type(index) is not list or not 1 <= len(index) <= MAX_DEPTH
                    or any(type(i) is not int or not 0 <= i < MAX_ENTRIES for i in index)
                    or type(name) is not str or not name or "\0" in name
                    or type(count) is not int or not 0 <= count <= MAX_ENTRIES
                    or type(size) is not int or not 0 <= size <= MAX_ID or type(storage) is not str
                    or storage not in _STORAGE or (storage in ("stream", "unavailable")) != bool(size)):
                raise ProtocolError("invalid logical EWF item data")
            key = tuple(index)
            parent = self._entries.get(key[:-1]) if len(key) > 1 else None
            if (len(self._entries) >= MAX_ENTRIES or key in self._entries or (len(key) > 1 and parent is None)
                    or key[-1] != children.get(key[:-1], 0) or (parent is not None and key[-1] >= parent.children)):
                raise ProtocolError("logical EWF parent or index mismatch")
            n = len(name.encode("utf-8"))
            label_bytes += n
            if n > MAX_NAME or label_bytes > MAX_NAMES:
                raise ProtocolError("logical EWF label limit exceeded")
            self._entries[key] = Entry(key, name, count, size, storage)
            children[key[:-1]] = key[-1] + 1

        self._execute({"op": "tree"}, MAX_ENTRIES + 1, receive)
        if not complete or any(entry.children != children.get(key, 0) for key, entry in self._entries.items()):
            raise ProtocolError("incomplete logical EWF tree")

    @property
    def entries(self) -> tuple[Entry, ...]:
        return tuple(self._entries.values())

    def _one(self, op: str, index: tuple[int, ...], kind: str, **fields: int) -> tuple[Entry, dict[str, Any]]:
        entry = self._entries.get(index)
        if entry is None or entry.storage not in _READABLE:
            raise ValueError("not a readable logical EWF stream")
        result = self._execute({"op": op, "entry": list(index), **fields}, 1)
        if len(result.artifacts) != 1:
            raise ProtocolError("missing logical EWF response")
        a = result.artifacts[0]
        if a.module != TASK or a.kind != kind or a.source_path != "/" or a.timestamp_ns is not None or a.attack:
            raise ProtocolError("unexpected logical EWF response")
        return entry, a.data

    def read_at(self, index: tuple[int, ...], offset: int, length: int) -> bytes:
        if (type(offset) is not int or not 0 <= offset <= MAX_ID
                or type(length) is not int or not 0 <= length <= MAX_RANGE):
            raise ValueError("invalid logical EWF read range")
        entry, reply = self._one("read", index, "data", offset=offset, length=length)
        size = min(length, max(0, entry.size - offset))
        encoded = reply.get("data")
        if set(reply) != {"data"} or type(encoded) is not str or len(encoded) != 4 * ((size + 2) // 3):
            raise ProtocolError("invalid logical EWF read response")
        try:
            data = base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise ProtocolError("invalid logical EWF data encoding") from exc
        if len(data) != size:
            raise ProtocolError("short logical EWF content")
        return data

    def digest(self, index: tuple[int, ...]) -> Digests:
        entry, reply = self._one("hash", index, "digest")
        if (set(reply) != {"size", "md5", "sha1", "sha256"} or type(reply["size"]) is not int
                or reply["size"] != entry.size):
            raise ProtocolError("invalid logical EWF digest response")
        for key, size in (("md5", 32), ("sha1", 40), ("sha256", 64)):
            value = reply[key]
            if type(value) is not str or len(value) != size or any(c not in "0123456789abcdef" for c in value):
                raise ProtocolError("invalid logical EWF digest")
        return Digests(entry.size, reply["md5"], reply["sha1"], reply["sha256"])

    def close(self) -> None:
        self._segments.close()

    def __enter__(self) -> IsolatedLogicalEwf:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
