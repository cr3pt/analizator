# FILE: src/analizator/plugins/standard/macos_notes.py
"""Apple Notes (T-028): ~/Library/Group Containers/group.com.apple.notes/NoteStore.sqlite.

Notes are rows of ZICCLOUDSYNCINGOBJECT with a title and dates (column names differ between
releases: ZTITLE1/ZTITLE, ZCREATIONDATE1/3, ZMODIFICATIONDATE1); the body is ZICNOTEDATA.ZDATA,
a gzip'ed protobuf: NoteStoreProto(field 2) -> Document(field 3) -> Note(field 2) = text.
Legacy NotesV7.storedata is not handled. Gunzip is bounded.
"""
import re
import sqlite3
import zlib
from collections.abc import Iterable, Iterator
from typing import Any

from analizator.artifacts.sqlite_evidence import open_evidence
from analizator.artifacts.sqlite_mem import ArtifactDbError, QueryDb, columns, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_cocoa

MODULE = "macos.notes"
MAX_ROWS = 200_000
MAX_NOTE = 16 << 20
NOTE_DB = re.compile(r"^/Users/(?P<user>[^/]+)/Library/(?:Group Containers/group\.com\.apple\.notes|"
                     r"Containers/com\.apple\.Notes/Data/Library/Notes)/NoteStore\.sqlite$")


def _varint(b: bytes, p: int) -> tuple[int, int]:
    v = shift = 0
    while p < len(b) and shift < 64:
        c = b[p]
        v |= (c & 0x7F) << shift
        p += 1
        if not c & 0x80:
            return v, p
        shift += 7
    raise ValueError("bad varint")


def proto_field(b: bytes, field: int) -> bytes | None:
    """First length-delimited value of `field` in a protobuf message."""
    p = 0
    while p < len(b):
        key, p = _varint(b, p)
        num, wt = key >> 3, key & 7
        if wt == 0:
            _, p = _varint(b, p)
        elif wt == 1:
            p += 8
        elif wt == 5:
            p += 4
        elif wt == 2:
            n, p = _varint(b, p)
            if num == field:
                return b[p:p + n]
            p += n
        else:
            raise ValueError(f"wire type {wt}")
    return None


def note_text(blob: Any) -> str | None:
    if not isinstance(blob, bytes) or not blob:
        return None
    try:
        d = zlib.decompressobj(31)
        raw = d.decompress(blob, MAX_NOTE) if blob[:2] == b"\x1f\x8b" else blob
        doc = proto_field(raw, 2)
        note = proto_field(doc, 3) if doc else None
        body = proto_field(note, 2) if note else None
    except (zlib.error, ValueError):
        return None
    return body.decode("utf-8", "backslashreplace")[:100_000] if body is not None else None


def _date(v: Any) -> int | None:
    return from_cocoa(v) if isinstance(v, int | float) and 0 < v < 4e9 else None


def _first(cols: set[str], *names: str) -> str | None:
    return next((n for n in names if n in cols), None)


def rows(con: QueryDb, path: str, user: str) -> Iterator[Artifact]:
    oc, dc = columns(con, "ZICCLOUDSYNCINGOBJECT"), columns(con, "ZICNOTEDATA")
    title = _first(oc, "ZTITLE1", "ZTITLE")
    if not title or not {"Z_PK", "ZNOTEDATA"} <= oc or not {"Z_PK", "ZDATA"} <= dc:
        raise ArtifactDbError("NoteStore tables missing or unknown schema")
    created = _first(oc, "ZCREATIONDATE3", "ZCREATIONDATE1", "ZCREATIONDATE")
    modified = _first(oc, "ZMODIFICATIONDATE1", "ZMODIFICATIONDATE")
    q = (f"SELECT o.Z_PK, o.{title}, {('o.' + created) if created else 'NULL'}, "
         f"{('o.' + modified) if modified else 'NULL'}, d.ZDATA FROM ZICCLOUDSYNCINGOBJECT o "
         f"JOIN ZICNOTEDATA d ON d.Z_PK = o.ZNOTEDATA LIMIT {MAX_ROWS}")
    for r in con.execute(q):
        yield Artifact(MODULE, "note", path, _date(r[3]) or _date(r[2]), {
            "severity": "info", "user": user, "note_id": r[0], "title": text(r[1], 500),
            "created_ns": _date(r[2]), "modified_ns": _date(r[3]), "text": note_text(r[4])})


def scan_notes(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        m = NOTE_DB.match(e.path)
        if m is None or e.kind != "file" or not e.allocated:
            continue
        try:
            con = open_evidence(fs, e, errors)
        except (OSError, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from rows(con, e.path, m["user"])
        except (sqlite3.Error, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
        finally:
            con.close()
