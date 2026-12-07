# FILE: src/analizator/artifacts/macos_tcc.py
"""macOS privacy permissions from TCC.db (T-015a): system and per-user databases.

Supports both schemas: `auth_value` (macOS 11+) and the older `allowed` column. Grants of
sensitive services to non-Apple clients are flagged "medium" for review.
"""
import re
import sqlite3
from collections.abc import Iterable, Iterator

from analizator.artifacts.sqlite_mem import ArtifactDbError, columns, open_bytes, read_all, text
from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact, FileEntry
from analizator.timeutil import from_unix_s

MODULE = "macos.tcc"
TCC_DB = re.compile(
    r"^(/Library|/Users/[^/]+/Library)/Application Support/com\.apple\.TCC/TCC\.db$")
AUTH = {0: "denied", 1: "unknown", 2: "allowed", 3: "limited"}
SENSITIVE = frozenset({
    "kTCCServiceSystemPolicyAllFiles", "kTCCServiceAccessibility", "kTCCServiceScreenCapture",
    "kTCCServiceListenEvent", "kTCCServicePostEvent", "kTCCServiceEndpointSecurityClient",
    "kTCCServiceDeveloperTool", "kTCCServiceMicrophone", "kTCCServiceCamera",
    "kTCCServiceSystemPolicySysAdminFiles",
})
_OPTIONAL = ("client_type", "auth_reason", "indirect_object_identifier", "last_modified")


def _decision(row: sqlite3.Row, cols: set[str]) -> str:
    if "auth_value" in cols:
        v = row["auth_value"]
        return AUTH.get(v, f"other:{v}") if isinstance(v, int) else "unknown"
    return "allowed" if row["allowed"] == 1 else "denied"


def _severity(service: str | None, client: str | None, decision: str) -> str:
    if decision in ("allowed", "limited") and service in SENSITIVE and \
            not (client or "").startswith("com.apple."):
        return "medium"
    return "info"


def _rows(con: sqlite3.Connection, db_path: str) -> Iterator[Artifact]:
    cols = columns(con, "access")
    if not {"service", "client"} <= cols or not ({"auth_value", "allowed"} & cols):
        raise ArtifactDbError("access table missing or unknown schema")
    picked = ["service", "client", *("auth_value" if "auth_value" in cols else "allowed",),
              *(c for c in _OPTIONAL if c in cols)]
    scope = "system" if db_path.startswith("/Library/") else "user"
    for row in con.execute(f"SELECT {', '.join(picked)} FROM access"):
        service, client = text(row["service"], 256), text(row["client"], 1024)
        decision = _decision(row, cols)
        ts = row["last_modified"] if "last_modified" in cols else None
        data: dict[str, object] = {
            "service": service, "client": client, "decision": decision, "scope": scope,
            "severity": _severity(service, client, decision)}
        for c in ("client_type", "auth_reason", "indirect_object_identifier"):
            if c in cols:
                data[c] = row[c] if isinstance(row[c], int) else text(row[c], 1024)
        yield Artifact(MODULE, "tcc_permission", db_path,
                       from_unix_s(ts) if isinstance(ts, int) and ts > 0 else None, data)


def scan_tcc(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or not TCC_DB.match(e.path):
            continue
        try:
            con = open_bytes(read_all(fs, e.path, e.size))
        except (OSError, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
            continue
        try:
            yield from _rows(con, e.path)
        except (sqlite3.Error, ArtifactDbError) as exc:
            errors.append(f"{e.path}: {exc}")
        finally:
            con.close()
