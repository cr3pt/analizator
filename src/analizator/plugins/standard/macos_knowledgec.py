# FILE: src/analizator/plugins/standard/macos_knowledgec.py
"""KnowledgeC.db (CoreDuet) events (T-016b): app usage/focus, backlight, lock state, web usage...

System: /private/var/db/CoreDuet/Knowledge/knowledgeC.db; per user:
~/Library/Application Support/Knowledge/knowledgeC.db. Rows of ZOBJECT become one artifact each
(time = ZSTARTDATE, Mac Absolute Time). Committed WAL frames are applied read-only.
"""
import re
import sqlite3
from collections.abc import Iterable, Iterator
from typing import Any

from analizator.artifacts.sqlite_evidence import open_evidence
from analizator.artifacts.sqlite_mem import ArtifactDbError, QueryDb, columns, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_cocoa

MODULE = "macos.knowledgec"
MAX_ROWS = 1_000_000
KNOWLEDGE_DB = re.compile(r"^((/private)?/var/db/CoreDuet/Knowledge|/Users/[^/]+/Library/Application Support/"
                          r"Knowledge)/knowledgeC\.db$")
_REQUIRED = {"ZSTREAMNAME", "ZSTARTDATE"}
_OPTIONAL = ("ZENDDATE", "ZVALUESTRING", "ZVALUEINTEGER", "ZVALUEDOUBLE", "ZSECONDSFROMGMT", "ZCREATIONDATE",
             "ZSOURCE")
_DATE_MAX = 4e9  # ~2127 in Mac Absolute Time; larger values are corrupt


def _date(v: Any) -> int | None:
    return from_cocoa(v) if isinstance(v, int | float) and 0 < v < _DATE_MAX else None


def _source_bundles(con: QueryDb) -> dict[int, str]:
    if not {"Z_PK", "ZBUNDLEID"} <= columns(con, "ZSOURCE"):
        return {}
    return {r["Z_PK"]: text(r["ZBUNDLEID"], 300) or "" for r in con.execute("SELECT Z_PK, ZBUNDLEID FROM ZSOURCE")}


def rows(con: QueryDb, db_path: str) -> Iterator[Artifact]:
    cols = columns(con, "ZOBJECT")
    if not _REQUIRED <= cols:
        raise ArtifactDbError("ZOBJECT table missing or unknown schema")
    picked = ["ZSTREAMNAME", "ZSTARTDATE", *(c for c in _OPTIONAL if c in cols)]
    sources = _source_bundles(con) if "ZSOURCE" in cols else {}
    scope = "user" if db_path.startswith("/Users/") else "system"
    q = f"SELECT {', '.join(picked)} FROM ZOBJECT ORDER BY ZSTARTDATE LIMIT {MAX_ROWS}"
    for r in con.execute(q):
        start, end = _date(r["ZSTARTDATE"]), _date(r["ZENDDATE"]) if "ZENDDATE" in cols else None
        data: dict[str, object] = {"severity": "info", "scope": scope, "stream": text(r["ZSTREAMNAME"], 200),
                                   "start_ns": start, "end_ns": end,
                                   "duration_s": (end - start) / 1e9 if start is not None and end is not None else None}
        if "ZVALUESTRING" in cols:
            data["value"] = text(r["ZVALUESTRING"], 1000)
        for c, k in (("ZVALUEINTEGER", "value_int"), ("ZVALUEDOUBLE", "value_double"),
                     ("ZSECONDSFROMGMT", "seconds_from_gmt")):
            if c in cols and isinstance(r[c], int | float):
                data[k] = r[c]
        if "ZSOURCE" in cols and r["ZSOURCE"] in sources:
            data["source_bundle"] = sources[r["ZSOURCE"]]
        yield Artifact(MODULE, "knowledgec_event", db_path, start, data)


def scan_knowledgec(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or not KNOWLEDGE_DB.match(e.path):
            continue
        try:
            con = open_evidence(fs, e, errors)
        except (OSError, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from rows(con, e.path)
        except (sqlite3.Error, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
        finally:
            con.close()
