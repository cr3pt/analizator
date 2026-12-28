"""One deep pass for relocated and not-yet-covered supported file formats."""
import sqlite3
from collections.abc import Iterable, Iterator
from dataclasses import replace

from analizator.artifacts.evtx_file import FILE_MAGIC
from analizator.artifacts.linux_journal_format import SIGNATURE as JOURNAL_SIGNATURE
from analizator.artifacts.regf import Hive
from analizator.artifacts.sqlite_mem import SQLITE_MAGIC, ArtifactDbError
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard import browsers, deep_srum, linux_journal, windows_evtx
from analizator.plugins.standard.windows_activity import Source
from analizator.preview.ese_pages import SIGNATURE as ESE_SIGNATURE

REGISTRY_MODULE = "windows.registry.deep_search"

def is_deep_file(entry: FileEntry) -> bool:
    return entry.kind == "file" and entry.allocated and entry.size >= 100


def _registry_backup(fs: FileSystem, entry: FileEntry) -> Artifact:
    source = Source(fs, entry.path, entry.size)
    if source.read(4096, 8) != b"hbin\0\0\0\0":
        raise ValueError("invalid first registry bin")
    hive = Hive(source)
    root = next(hive.keys(), None)
    if root is None:
        raise ValueError("missing root registry key")
    return Artifact(REGISTRY_MODULE, "registry_hive_copy", entry.path, root.time, {
        "severity": "info", "discovery": "deep_signature", "source_inode": entry.inode,
        "root_key": root.path, "dirty": hive.dirty, "size": entry.size,
        "time_basis": "registry_root_key_last_write",
    })


def _named_browser(fs: FileSystem, entry: FileEntry, errors: list[str]) -> Iterator[Artifact]:
    for row in browsers.scan_browsers(fs, (entry,), errors):
        yield replace(row, module=browsers.DEEP_MODULE, data={**row.data, "discovery": "deep_signature"})


def scan_deep_formats(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str], *,
                      covered: frozenset[str] = frozenset()) -> Iterator[Artifact]:
    header = getattr(fs, "read_header", None)
    for entry in entries:
        if not is_deep_file(entry):
            continue
        try:
            prefix = (header(entry, len(SQLITE_MAGIC)) if header is not None
                      else fs.read(entry.path, 0, len(SQLITE_MAGIC)))
            if len(prefix) != len(SQLITE_MAGIC):
                raise ArtifactDbError("short file header")
            named_browser = browsers.standard_candidate(entry)
            if prefix == SQLITE_MAGIC:
                if named_browser and "browsers" not in covered:
                    yield from _named_browser(fs, entry, errors)
                elif not named_browser:
                    yield from browsers.deep_history(fs, entry, errors)
            elif prefix.startswith(FILE_MAGIC) and entry.size >= 4096:
                if "evtx" not in covered or not windows_evtx.is_evtx(entry):
                    yield from windows_evtx.scan_evtx_file(fs, entry, errors, discovered=True)
            elif prefix.startswith(JOURNAL_SIGNATURE):
                yield from linux_journal.scan_relocated_journal(fs, entry, errors, include_standard="journal" not in covered)
            elif prefix[4:8] == ESE_SIGNATURE:
                yield from deep_srum.scan_renamed_srum(fs, entry, prefix, errors, include_standard="winactivity" not in covered)
                if named_browser and "browsers" not in covered:
                    yield from _named_browser(fs, entry, errors)
            elif prefix.startswith(b"regf") and entry.size >= 8192:
                # The standard activity detector does not cover all these hives,
                # and its execution traces don't replace this root-only metadata.
                yield _registry_backup(fs, entry)
            elif named_browser and "browsers" not in covered and entry.path.lower().endswith(".plist"):
                yield from _named_browser(fs, entry, errors)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            errors.append(f"deep search: {entry.path}: {exc}"[:512])
