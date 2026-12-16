"""Immutable data types. All timestamps: int nanoseconds since Unix epoch, UTC."""
from dataclasses import dataclass, field, replace
from typing import Literal

EntryKind = Literal["file", "dir", "symlink", "other"]


@dataclass(frozen=True, slots=True)
class ImageInfo:
    path: str
    size: int
    format: str
    sector_size: int = 512


@dataclass(frozen=True, slots=True)
class Partition:
    index: int
    offset: int
    length: int
    scheme: str
    type_id: str
    label: str | None = None


@dataclass(frozen=True, slots=True)
class FileEntry:
    path: str
    inode: int
    kind: EntryKind
    size: int
    allocated: bool = True
    mtime_ns: int | None = None
    atime_ns: int | None = None
    ctime_ns: int | None = None
    btime_ns: int | None = None


@dataclass(frozen=True, slots=True)
class Artifact:
    module: str
    kind: str
    source_path: str
    timestamp_ns: int | None = None
    data: dict[str, object] = field(default_factory=dict)
    attack: tuple[str, ...] = ()

    def normalized_time(self) -> "Artifact":
        """IPC and SQLite share a signed 64-bit nanosecond field. Preserve invalid source values."""
        ts = self.timestamp_ns
        if ts is None or (type(ts) is int and -(1 << 63) <= ts < 1 << 63):
            return self
        key = "_invalid_timestamp_ns"
        while key in self.data:
            key += "_"
        return replace(self, timestamp_ns=None,
                       data={**self.data, key: {"type": type(ts).__name__, "value": repr(ts)[:512]}})


@dataclass(frozen=True, slots=True)
class AuditEvent:
    ts_ns: int
    actor: str
    action: str
    target: str
    prev_hash: str
    sha256: str | None = None
    details: dict[str, object] = field(default_factory=dict)
