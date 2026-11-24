"""Module boundaries. Evidence is only ever read, never written or executed (SPEC 4.1)."""
from collections.abc import Callable, Iterator
from typing import Protocol, runtime_checkable

from analizator.contracts.types import (
    Artifact,
    AuditEvent,
    FileEntry,
    ImageInfo,
    Partition,
)


@runtime_checkable
class ImageSource(Protocol):
    def info(self) -> ImageInfo: ...
    def read_at(self, offset: int, size: int) -> bytes: ...
    def close(self) -> None: ...


@runtime_checkable
class FileSystem(Protocol):
    fs_type: str

    def walk(self, path: str = "/") -> Iterator[FileEntry]: ...
    def stat(self, path: str) -> FileEntry: ...
    def read(self, path: str, offset: int, size: int) -> bytes: ...
    def xattrs(self, path: str) -> dict[str, bytes]: ...


@runtime_checkable
class Volume(Protocol):
    partition: Partition

    def open_filesystem(self) -> FileSystem: ...


@runtime_checkable
class IngestModule(Protocol):
    name: str
    version: str

    def run(self, fs: FileSystem, emit: Callable[[Artifact], None]) -> None: ...


@runtime_checkable
class AuditSink(Protocol):
    def record(self, event: AuditEvent) -> None: ...
