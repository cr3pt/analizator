# FILE: src/analizator/plugins/standard/macos_tcc.py
"""macOS privacy permissions from TCC.db (T-015a): system and per-user databases.

Supports both schemas: `auth_value` (macOS 11+) and the older `allowed` column. Grants of
sensitive services to non-Apple clients are flagged "medium" for review.
"""
import re
import sqlite3
from collections.abc import Callable, Iterable, Iterator
from typing import Any

from analizator.artifacts.sqlite_evidence import open_evidence
from analizator.artifacts.sqlite_mem import ArtifactDbError, QueryDb, columns, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.native_core import kernel
from analizator.timeutil import from_unix_s

_tcc_decision = kernel("tcc_decision")


MODULE = "macos.tcc"
TCC_DB = re.compile(
    r"^(/Library|/Users/[^/]+/Library)/Application Support/com\.apple\.TCC/TCC\.db$")
MAX_TARGET_DIRS = 8192


def is_tcc_entry(entry: FileEntry) -> bool:
    return entry.kind == "file" and entry.allocated and bool(TCC_DB.match(entry.path))


def candidate_entries(fs: FileSystem, fallback: Callable[[], Iterator[FileEntry]],
                      observe: Callable[[int], None] | None = None) -> Iterator[FileEntry]:
    """Visit only directories that can contain a path accepted by TCC_DB."""
    walked = 0

    def counted(entries: Iterator[FileEntry]) -> Iterator[FileEntry]:
        nonlocal walked
        if observe is None:
            yield from entries
            return
        for e in entries:
            walked += 1
            if walked % 1024 == 0:
                observe(walked)
            yield e
        observe(walked)

    direct = getattr(fs, "direct_children", None)
    if not callable(direct):
        yield from filter(is_tcc_entry, counted(fallback()))
        return

    found: list[FileEntry] = []
    seen_dirs: set[int] = set()
    seen_paths: set[str] = set()
    warnings = getattr(fs, "errors", ())
    last_warning = len(warnings)

    def visit(path: str, parts: tuple[str, ...]) -> None:
        base = path.rstrip("/")
        # Close this iterator before opening any candidate subdirectories.
        following: list[tuple[str, tuple[str, ...]]] = []
        for entry in counted(direct(path)):
            parent, _, name = entry.path.rpartition("/")
            if parent != base or name in ("", ".", ".."):
                raise ValueError("non-direct filesystem entry in TCC lookup")
            if not parts:
                if is_tcc_entry(entry):
                    found.append(entry)
                    if len(found) > MAX_TARGET_DIRS:
                        raise OverflowError("TCC candidate budget exhausted")
                continue
            if entry.kind != "dir" or not entry.allocated:
                continue
            needed, *rest = parts
            if needed == "$roots":
                if name == "Library":
                    rest = ["Application Support", "com.apple.TCC"]
                elif name == "Users":
                    rest = ["$user", "Library", "Application Support", "com.apple.TCC"]
                else:
                    continue
            elif needed != "$user" and needed != name:
                continue
            if entry.path in seen_paths or (entry.inode and entry.inode in seen_dirs):
                # Defer ambiguous directory aliases to the full traversal.
                raise ValueError("directory alias in TCC lookup")
            seen_paths.add(entry.path)
            if entry.inode:
                seen_dirs.add(entry.inode)
            if len(seen_paths) > MAX_TARGET_DIRS:
                raise OverflowError("TCC directory search budget exhausted")
            following.append((entry.path, tuple(rest)))
        for next_path, remaining in following:
            visit(next_path, remaining)

    try:
        visit("/", ("$roots",))
    except (OSError, LookupError, ValueError, OverflowError):
        pass
    else:
        if len(warnings) == last_warning:
            yield from found
            return
    # Nothing has been emitted yet, so the ordinary walk cannot duplicate hits.
    yield from filter(is_tcc_entry, counted(fallback()))


AUTH = {0: "denied", 1: "unknown", 2: "allowed", 3: "limited"}
SENSITIVE = frozenset({
    "kTCCServiceSystemPolicyAllFiles", "kTCCServiceAccessibility", "kTCCServiceScreenCapture",
    "kTCCServiceListenEvent", "kTCCServicePostEvent", "kTCCServiceEndpointSecurityClient",
    "kTCCServiceDeveloperTool", "kTCCServiceMicrophone", "kTCCServiceCamera",
    "kTCCServiceSystemPolicySysAdminFiles",
})
_OPTIONAL = ("client_type", "auth_reason", "indirect_object_identifier", "last_modified")


def _decision(row: Any, cols: set[str]) -> str:
    if "auth_value" in cols:
        v = row["auth_value"]
        return AUTH.get(v, f"other:{v}") if isinstance(v, int) else "unknown"
    return "allowed" if row["allowed"] == 1 else "denied"


def _severity(service: str | None, client: str | None, decision: str) -> str:
    if decision in ("allowed", "limited") and service in SENSITIVE and \
            not (client or "").startswith("com.apple."):
        return "medium"
    return "info"


def _rows(con: QueryDb, db_path: str) -> Iterator[Artifact]:
    cols = columns(con, "access")
    if not {"service", "client"} <= cols or not ({"auth_value", "allowed"} & cols):
        raise ArtifactDbError("access table missing or unknown schema")
    picked = ["service", "client", *("auth_value" if "auth_value" in cols else "allowed",),
              *(c for c in _OPTIONAL if c in cols)]
    scope = "system" if db_path.startswith("/Library/") else "user"
    for row in con.execute(f"SELECT {', '.join(picked)} FROM access"):
        service, client = text(row["service"], 256), text(row["client"], 1024)
        if _tcc_decision:
            modern = "auth_value" in cols
            decision, severity = _tcc_decision(row["auth_value" if modern else "allowed"], modern,
                                               service in SENSITIVE, (client or "").startswith("com.apple."))
        else:
            decision = _decision(row, cols)
            severity = _severity(service, client, decision)
        ts = row["last_modified"] if "last_modified" in cols else None
        data: dict[str, object] = {
            "service": service, "client": client, "decision": decision, "scope": scope,
            "severity": severity}
        for c in ("client_type", "auth_reason", "indirect_object_identifier"):
            if c in cols:
                data[c] = row[c] if isinstance(row[c], int) else text(row[c], 1024)
        yield Artifact(MODULE, "tcc_permission", db_path,
                       from_unix_s(ts) if isinstance(ts, int) and ts > 0 else None, data)


def scan_tcc(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if not is_tcc_entry(e):
            continue
        try:
            con = open_evidence(fs, e, errors)
        except (OSError, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from _rows(con, e.path)
        except (sqlite3.Error, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
        finally:
            con.close()
