"""Read-only logical AD1 session. Keep labels separate from host paths."""

import base64
import os
import re
import stat
import struct
from dataclasses import dataclass
from pathlib import Path

from analizator.contracts.types import Artifact
from analizator.hashing import CHUNK, Digests, hash_chunks
from analizator.imageio.blob import FileBlob
from analizator.ipc.messages import MAX_ID, ProtocolError
from analizator.worker.evidence import EvidenceReadHandler
from analizator.worker.gate import require_worker_sandbox
from analizator.worker.limits import Limits
from analizator.worker.supervisor import run_worker

TASK = "analizator.worker.tasks.ad1"


@dataclass(frozen=True, slots=True)
class LogicalItem:
    key: int
    parent: int
    name: str
    kind: int
    size: int


def _number(value: object) -> int:
    if type(value) is not int or not 0 <= value <= MAX_ID:
        raise ProtocolError("invalid AD1 number")
    return value


def _hex(value: object, length: int) -> str:
    if type(value) is not str or len(value) != length or not re.fullmatch("[0-9a-f]+", value):
        raise ProtocolError("invalid AD1 digest")
    return value


def _identity(info: os.stat_result) -> tuple[int, ...]:
    return info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns


class _Segments:
    """Physical concatenation for IPC and hashing. Only fixed sibling names are allowed."""

    def __init__(self, first: FileBlob, path: str, count: int, stride: int):
        source = Path(path)
        if (
            source.suffix.lower() != ".ad1"
            or not 2 <= count <= 128
            or stride <= 512
            or first.size != stride
        ):
            raise ValueError("AD1: invalid first segment or unsupported set size")
        prefix = first.pread(44, 0)
        self.parts = [first]
        self.closed = False
        self.stride = stride
        self.snapshots = [_identity(first.stat())]
        try:
            for number in range(2, count + 1):
                sibling = source.with_suffix(source.suffix[:-1] + str(number))
                try:
                    info = sibling.lstat()
                except FileNotFoundError as exc:
                    raise ValueError(
                        f"AD1: incomplete segment set; missing {sibling.name} "
                        f"(part {number} of {count} declared by the first segment)"
                    ) from exc
                if not stat.S_ISREG(info.st_mode) or sibling.is_symlink() or sibling.is_junction():
                    raise ValueError("AD1: unsafe segment path")
                part = FileBlob(str(sibling), regular_only=True)
                self.parts.append(part)
                if _identity(info) != _identity(part.stat()):
                    raise OSError("AD1 segment changed while opening")
                expected = prefix[:24] + struct.pack("<I", number) + prefix[28:]
                if part.pread(44, 0) != expected:
                    raise ValueError("AD1: inconsistent segment header")
                self.snapshots.append(_identity(info))
                if not 512 < part.size <= stride or (number < count and part.size != stride):
                    raise ValueError("AD1: invalid segment length")
            self.size = sum(part.size for part in self.parts)
        except BaseException:
            self.close()
            raise

    def check(self) -> None:
        for part, before in zip(self.parts, self.snapshots, strict=True):
            if before != _identity(part.stat()) or before != _identity(os.stat(part.name)):
                raise OSError("AD1 segment changed during scan")

    def pread(self, n: int, offset: int) -> bytes:
        if offset < 0 or n < 0 or offset + n > self.size:
            raise ValueError("AD1: physical range outside set")
        result = bytearray()
        while n:
            index, within = divmod(offset, self.stride)
            take = min(n, self.stride - within)
            block = self.parts[index].pread(take, within)
            if len(block) != take:
                raise OSError("short AD1 segment read")
            result.extend(block)
            offset += take
            n -= take
        return bytes(result)

    def close(self) -> None:
        self.closed = True
        for part in self.parts:
            part.close()


class IsolatedAD1:
    def __init__(self, path: str):
        require_worker_sandbox()
        first = FileBlob(path)
        self._file: FileBlob | _Segments = first
        self._items: dict[int, LogicalItem] = {}
        try:
            # Probe only the fixed segment prefix. The worker validates the complete set.
            prefix = first.pread(44, 0)
            if len(prefix) == 44 and prefix[:16] == b"ADSEGMENTEDFILE\0":
                number, count, stride, margin = struct.unpack_from("<IIQI", prefix, 24)
                if number == 1 and count > 1 and margin == 512:
                    self._file = _Segments(first, path, count, stride)
            self._tree()
            self._check_segments()
        except BaseException:
            self.close()
            raise

    @property
    def segment_sizes(self) -> list[int]:
        if isinstance(self._file, _Segments):
            return [part.size for part in self._file.parts]
        return [self._file.size]

    def _check_segments(self) -> None:
        if isinstance(self._file, _Segments):
            self._file.check()

    def _handler(self) -> EvidenceReadHandler:
        return EvidenceReadHandler(self._file.size, lambda off, n: self._file.pread(n, off))

    def _tree(self) -> None:
        budget = 16 << 20
        complete = False

        def receive(a: Artifact) -> None:
            nonlocal budget, complete
            d = a.data
            if complete or a.module != TASK:
                raise ProtocolError("unexpected AD1 message")
            if a.kind == "total":
                if (
                    not self._items
                    or type(d.get("count")) is not int
                    or d["count"] != len(self._items)
                ):
                    raise ProtocolError("incomplete AD1 tree")
                complete = True
                return
            if a.kind != "item":
                raise ProtocolError("invalid AD1 item")
            key, parent, name = _number(d.get("key")), _number(d.get("parent")), d.get("name")
            if (
                not 0 < key < self._file.size
                or key in self._items
                or (parent and parent not in self._items)
            ):
                raise ProtocolError("invalid AD1 relationship")
            if type(name) is not str or not name or "\0" in name:
                raise ProtocolError("invalid AD1 label")
            try:
                n = len(name.encode())
            except UnicodeError as exc:
                raise ProtocolError("invalid AD1 label") from exc
            budget -= n
            if n > 4096 or budget < 0 or len(self._items) >= 100_000:
                raise ProtocolError("AD1 tree limit exceeded")
            self._items[key] = LogicalItem(
                key, parent, name, _number(d.get("kind")), _number(d.get("size"))
            )

        result = run_worker(
            TASK,
            Limits(max_artifacts=100_001),
            self._handler(),
            params={"op": "tree", "size": self._file.size},
            sandbox=True,
            on_artifact=receive,
        )
        if result.status != "ok" or result.errors or not complete:
            raise OSError(f"AD1 tree unavailable ({result.status})")

    @property
    def items(self) -> tuple[LogicalItem, ...]:
        return tuple(self._items.values())

    def container_digests(self) -> Digests:
        """Hash all physical segments in order, including their headers."""
        if self._file.closed:
            raise ValueError("closed AD1 session")
        result = hash_chunks(
            self._file.pread(min(CHUNK, self._file.size - offset), offset)
            for offset in range(0, self._file.size, CHUNK)
        )
        if result.size != self._file.size:
            raise OSError("short AD1 segment read")
        self._check_segments()
        return result

    def hash_streams(self) -> dict[int, Digests]:
        """Accept only a complete scan of the same logical entries as the open tree."""
        if self._file.closed:
            raise ValueError("closed AD1 session")
        expected = {key for key, item in self._items.items() if item.kind != 5}
        found: dict[int, Digests] = {}

        def receive(a: Artifact) -> None:
            data = a.data
            key = _number(data.get("key"))
            if a.module != TASK or a.kind != "digest" or key not in expected or key in found:
                raise ProtocolError("unexpected AD1 digest")
            item = self._items[key]
            if (
                data.get("name") != item.name
                or _number(data.get("parent")) != item.parent
                or _number(data.get("kind")) != item.kind
                or _number(data.get("size")) != item.size
            ):
                raise ProtocolError("AD1 entry changed")
            found[key] = Digests(
                item.size,
                _hex(data.get("md5"), 32),
                _hex(data.get("sha1"), 40),
                _hex(data.get("sha256"), 64),
            )

        result = run_worker(
            TASK,
            Limits(max_artifacts=max(1, len(expected))),
            self._handler(),
            params={"op": "hash", "size": self._file.size},
            sandbox=True,
            on_artifact=receive,
        )
        if result.status != "ok" or result.errors or found.keys() != expected:
            raise OSError(f"AD1 scan incomplete ({result.status})")
        self._check_segments()
        return found

    def ftk_logical_digests(self) -> tuple[str, str]:
        """Run FTK-compatible verification without exporting decoded evidence."""
        if self._file.closed:
            raise ValueError("closed AD1 session")
        single = self._file if isinstance(self._file, FileBlob) else None
        before = _identity(single.stat()) if single is not None else None
        self._check_segments()
        result = run_worker(
            TASK, Limits(max_artifacts=1), self._handler(),
            params={"op": "ftk", "size": self._file.size}, sandbox=True,
        )
        if result.status != "ok" or result.errors or len(result.artifacts) != 1:
            raise OSError(f"AD1 FTK logical verification unavailable ({result.status})")
        artifact = result.artifacts[0]
        if artifact.module != TASK or artifact.kind != "ftk_logical" or set(artifact.data) != {"md5", "sha1"}:
            raise ProtocolError("invalid AD1 FTK logical result")
        self._check_segments()
        if single is not None and (before != _identity(single.stat()) or before != _identity(os.stat(single.name))):
            raise OSError("AD1 source changed during FTK logical verification")
        return _hex(artifact.data["md5"], 32), _hex(artifact.data["sha1"], 40)

    def read_at(self, key: int, offset: int, length: int) -> bytes:
        if self._file.closed:
            raise ValueError("closed AD1 session")
        params = {
            "op": "read",
            "size": self._file.size,
            "key": key,
            "offset": offset,
            "length": length,
        }
        if (
            any(type(x) is not int or not 0 <= x <= MAX_ID for x in (key, offset, length))
            or length > 512 << 10
        ):
            raise ValueError("invalid AD1 preview range")
        item = self._items[key]
        if item.kind == 5:
            raise IsADirectoryError(item.name)
        expected = max(0, min(length, item.size - offset))
        if not expected:
            return b""
        result = run_worker(
            TASK, Limits(max_artifacts=1), self._handler(), params=params, sandbox=True
        )
        if result.status != "ok" or result.errors or len(result.artifacts) != 1:
            raise OSError(f"AD1 read failed ({result.status})")
        a = result.artifacts[0]
        encoded = a.data.get("bytes")
        if (
            a.module != TASK
            or a.kind != "data"
            or type(encoded) is not str
            or len(encoded) != 4 * ((expected + 2) // 3)
        ):
            raise ProtocolError("invalid AD1 response")
        try:
            raw = base64.b64decode(encoded, validate=True)
        except ValueError as exc:
            raise ProtocolError("invalid AD1 encoding") from exc
        if len(raw) != expected:
            raise ProtocolError("invalid AD1 length")
        self._check_segments()
        return raw

    def close(self) -> None:
        self._file.close()

    def __enter__(self) -> IsolatedAD1:
        return self

    def __exit__(self, *exc: object) -> None:
        self.close()
