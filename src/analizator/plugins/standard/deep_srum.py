"""Recognize renamed SRUM databases by ESE header and validated catalog schema."""
import struct
from collections.abc import Iterator
from dataclasses import dataclass, replace

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.windows_activity import TABLES, Source, srum_tables
from analizator.preview.ese_db import catalog
from analizator.preview.ese_pages import SIGNATURE, EseError, Pages, read_header
from analizator.preview.ese_record import CATALOG_ROOT, Table

MAX_FILE = 512 << 20
MAX_SCAN_READ = 512 << 20  # Includes repeated reads through ESE catalog/data B-trees.
MAX_PROBE_READ = 8 << 20
ESE_VERSION = (0x620).to_bytes(4, "little")
_ID_TABLE = "srudbidmaptable"
_I32 = (4, 14)
_I64 = (5, 15)
_ID_FIELDS = {"idindex": _I32, "idtype": (2, 3, 4), "idblob": (9, 11)}
_COMMON = {"autoincid": _I32, "timestamp": (8,), "appid": _I32, "userid": _I32}
_REQUIRED = {
    "srum_network": {"bytessent": _I64, "bytesrecvd": _I64},
    "srum_resources": {"foregroundcycletime": _I64, "backgroundcycletime": _I64},
    "srum_connectivity": {"connectedtime": (*_I32, *_I64), "connectstarttime": (8, *_I64)},
}


@dataclass
class _BoundedSource(Source):
    read_left: int = MAX_PROBE_READ

    def read(self, offset: int, length: int) -> bytes:
        if length > self.read_left:
            raise EseError("renamed SRUM read budget exhausted")
        self.read_left -= length
        return super().read(offset, length)


def _matches(table: Table, expected: dict[str, tuple[int, ...]], pages: Pages) -> bool:
    # Database headers occupy the first two pages, so the final possible root
    # page number is smaller than the count of physical pages.
    if not 1 <= table.fdp < pages.h.pages:
        return False
    types = {c.name.casefold(): c.type for c in table.columns}
    return len(types) == len(table.columns) and all(types.get(n) in kinds for n, kinds in expected.items())


def _srum_tables(tables: list[Table], pages: Pages) -> list[Table]:
    ids = [t for t in tables if t.name.casefold() == _ID_TABLE]
    if len(ids) != 1 or not _matches(ids[0], _ID_FIELDS, pages):
        return []
    valid = []
    for guid, kind in TABLES.items():
        matches = [t for t in tables if t.name.upper() == guid]
        if len(matches) == 1 and _matches(matches[0], _COMMON | _REQUIRED[kind], pages):
            valid.append(matches[0])
    if not valid:
        return []
    return [t for t in tables if t is ids[0] or any(t is candidate for candidate in valid)]


def is_renamed_srum_candidate(entry: FileEntry, header: bytes, *, include_standard: bool = False) -> bool:
    return (
        entry.kind == "file"
        and entry.allocated
        and 6 * 2048 <= entry.size <= MAX_FILE
        and (include_standard or entry.path.replace("\\", "/").rsplit("/", 1)[-1].casefold() != "srudb.dat")
        and header[4:12] == SIGNATURE + ESE_VERSION
    )


def scan_renamed_srum(
    fs: FileSystem, entry: FileEntry, header: bytes, errors: list[str], *, include_standard: bool = False,
) -> Iterator[Artifact]:
    if not is_renamed_srum_candidate(entry, header, include_standard=include_standard):
        return
    src = _BoundedSource(fs, entry.path, entry.size)
    try:
        pages = Pages(src, read_header(src))
        if (pages.h.version != int.from_bytes(ESE_VERSION, "little")
                or entry.size < (CATALOG_ROOT + 2) * pages.h.page_size):
            return
        tables = _srum_tables(catalog(pages), pages)
    except (ValueError, OSError, LookupError, OverflowError, TypeError, struct.error):
        return  # Not yet identified as SRUM; damaged/generic ESE are not findings.
    if not tables:
        return
    src.read_left += MAX_SCAN_READ - MAX_PROBE_READ
    try:
        for artifact in srum_tables(src, pages, tables):
            stamp = artifact.timestamp_ns
            if stamp is not None and not -(1 << 63) <= stamp < (1 << 63):
                stamp = None
            yield replace(artifact, timestamp_ns=stamp, data={
                **artifact.data, "discovery": "deep_signature",
            })
    except (ValueError, OSError, LookupError, OverflowError, TypeError, struct.error) as exc:
        errors.append(f"{entry.path}: renamed SRUM: {exc}"[:480])
