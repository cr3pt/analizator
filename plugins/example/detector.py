"""Nieaktywny przykład detektora. Nie importowany przez Analizator."""
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "example.log"
CANDIDATE = "analizator-example.log"
HEADER = b"ANALIZATOR-EXAMPLE v1\n"
MAX_FILE = 1 << 20


def scan(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    """Kwalifikacja po metadanych, tani odczyt sygnatury, artefakt bez treści."""
    for entry in entries:
        if (entry.kind != "file" or not entry.allocated
                or entry.path.rsplit("/", 1)[-1].casefold() != CANDIDATE):
            continue
        if entry.size < len(HEADER):
            continue
        if entry.size > MAX_FILE:
            errors.append(f"{entry.path}: example detector size limit exceeded")
            continue
        try:
            head = fs.read(entry.path, 0, len(HEADER))
        except (OSError, ValueError) as exc:
            errors.append(f"{entry.path}: {exc}")
            continue
        if len(head) != len(HEADER):
            errors.append(f"{entry.path}: short read of example header")
            continue
        if head == HEADER:
            yield Artifact(MODULE, "example_log", entry.path, entry.mtime_ns,
                           {"severity": "info", "format": "example-v1", "size": entry.size})
