"""One signature pass for relocated browser databases, EVTX and Windows registry backups."""
import re
import sqlite3
from collections.abc import Iterable, Iterator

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
_REGULAR_HIVE = re.compile(
    r"(?:^|/)(?:windows|winnt)/system32/config/(?:sam|security|software|system|default|components|drivers)$"
    r"|^/(?:users|documents and settings)/[^/]+/(?:ntuser\.dat|appdata/local/microsoft/windows/usrclass\.dat)$"
    r"|(?:^|/)(?:windows|winnt)/appcompat/programs/amcache\.hve$",
    re.I,
)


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


def scan_deep_formats(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    header = getattr(fs, "read_header", None)
    for entry in entries:
        if not is_deep_file(entry):
            continue
        try:
            prefix = (header(entry, len(SQLITE_MAGIC)) if header is not None
                      else fs.read(entry.path, 0, len(SQLITE_MAGIC)))
            if len(prefix) != len(SQLITE_MAGIC):
                raise ArtifactDbError("short file header")
            if prefix == SQLITE_MAGIC and browsers.deep_candidate(entry):
                yield from browsers.deep_history(fs, entry, errors)
            elif prefix.startswith(FILE_MAGIC) and entry.size >= 4096 and not windows_evtx.is_evtx(entry):
                yield from windows_evtx.scan_evtx_file(fs, entry, errors, discovered=True)
            elif prefix.startswith(JOURNAL_SIGNATURE):
                yield from linux_journal.scan_relocated_journal(fs, entry, errors)
            elif prefix[4:8] == ESE_SIGNATURE:
                yield from deep_srum.scan_renamed_srum(fs, entry, prefix, errors)
            elif prefix.startswith(b"regf") and entry.size >= 8192:
                if not _REGULAR_HIVE.search(entry.path.replace("\\", "/")):
                    yield _registry_backup(fs, entry)
        except (OSError, ValueError, RuntimeError, sqlite3.Error) as exc:
            errors.append(f"deep search: {entry.path}: {exc}"[:512])
