"""Immutable data types. All timestamps: int nanoseconds since Unix epoch, UTC."""
from dataclasses import dataclass, field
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


@dataclass(frozen=True, slots=True)
class AuditEvent:
    ts_ns: int
    actor: str
    action: str
    target: str
    prev_hash: str
    sha256: str | None = None
    details: dict[str, object] = field(default_factory=dict)
