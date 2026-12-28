"""Bounded local LLM selection from saved artifact IDs and exact evidence scope."""
import hashlib
import json
import re
import sqlite3
from collections.abc import Iterator, Sequence
from pathlib import Path
from typing import Any

from analizator.known import Scope
from analizator.llm.select import COLS, _rows

MAX_SELECTION = 64
MAX_REQUEST_BYTES = 1 << 20
MAX_TARGETED_ROWS = 2000
_DIGEST = re.compile(r"[a-f0-9]{64}\Z")
_SCOPE_KEYS = ("evidence_id", "partition", "volume", "snapshot", "shadow")
_INT_META = frozenset({"inode", "size", "mtime_ns", "atime_ns", "ctime_ns", "btime_ns"})
_META_KEYS = _INT_META | {"allocated", "kind", "sha256"}


def _integer(value: Any, low: int = 0, high: int = 1 << 63) -> bool:
    return type(value) is int and low <= value < high


def _selection_size(items: Sequence[Any]) -> None:
    if not 0 < len(items) <= MAX_SELECTION:
        raise ValueError(f"Select between 1 and {MAX_SELECTION} records or files")


def artifact_ids(values: Sequence[Any]) -> list[int]:
    _selection_size(values)
    if not all(_integer(v, 1) for v in values):
        raise ValueError("Invalid selected artifact ID")
    return list(dict.fromkeys(values))


def file_scopes(values: Sequence[Any]) -> list[dict[str, Any]]:
    _selection_size(values)
    out = []
    seen = set()
    for v in values:
        if type(v) is not dict or set(v) != {"path", "image_path_key", "metadata", *_SCOPE_KEYS}:
            raise ValueError("Invalid selected file record")
        path, key, meta = (v[k] for k in ("path", "image_path_key", "metadata"))
        part, vol, snap, shadow, evid = (v[k] for k in ("partition", "volume", "snapshot", "shadow", "evidence_id"))
        if (type(path) is not str or len(path) > 4096 or not path.startswith("/") or path == "/"
                or "\0" in path or any(piece in {"", ".", ".."} for piece in path[1:].split("/"))
                or type(key) is not str or _DIGEST.fullmatch(key) is None
                or not _integer(part) or not _integer(vol)
                or (snap is not None and (type(snap) is not str or not 1 <= len(snap) <= 1024 or "\0" in snap))
                or (shadow is not None and (snap is not None or not _integer(shadow)))
                or (evid is not None and not _integer(evid, 1))):
            raise ValueError("Invalid selected file scope")
        if type(meta) is not dict or not set(meta) <= _META_KEYS:
            raise ValueError("Invalid selected file metadata")
        for field, info in meta.items():
            valid = (info is None or _integer(info, -(1 << 63) if field.endswith("_ns") else 0)
                     if field in _INT_META else
                     type(info) is bool if field == "allocated" else
                     type(info) is str and info in ("file", "symlink", "other") if field == "kind" else
                     type(info) is str and _DIGEST.fullmatch(info) is not None)
            if not valid:
                raise ValueError("Invalid selected file metadata value")
        scope = (key, part, vol, snap, shadow, evid, path)
        if scope not in seen:
            seen.add(scope)
            out.append(v)
    return out


def metadata_text(payload: dict[str, Any]) -> str:
    # Compact metadata leaves room for scan findings, and only bounded, validated
    # selections and reports reach this serialization.
    return json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":"), default=str)


def vm_findings(case_dir: Path, file: dict[str, Any]) -> tuple[list[dict[str, Any]], int, int]:
    from analizator.vm import history, protocol

    try:
        reports, unscoped, omitted = history.matched(
            case_dir, source_key=file["image_path_key"], file_path=file["path"],
            partition=file["partition"], volume=file["volume"], snapshot=file["snapshot"],
            shadow=file["shadow"], digest=file["metadata"].get("sha256"))
    except (OSError, ValueError):
        return [], 0, 1
    findings = []
    for item in reports:
        report = item["report"]
        try:
            engines = report["engines"]
            if type(engines) is not dict or set(engines) != set(protocol.ENGINES) or report["format"] not in protocol.FORMATS:
                raise ValueError("invalid saved VM report")
            for engine in engines.values():
                protocol.validate_engine(engine)
            if "members" in report:
                protocol.validate_members(report["members"], engines)
        except (ValueError, KeyError, TypeError):
            omitted += 1
            continue
        findings.append({k: report[k] for k in ("format", "sha256", "size", "members_truncated") if k in report}
                        | {"record": "VM report", "status": item["status"]})
        for name, result in engines.items():
            findings.append({"record": "VM engine", "engine": name,
                             "sha256": report["sha256"], **result})
        for member in report.get("members", ()):
            findings.append({"record": "VM archive member", **member})
    return findings, unscoped, omitted


def read_request(path: str, *, files: bool) -> dict[str, Any]:
    key = "files" if files else "artifact_ids"
    with Path(path).open("rb") as stream:
        raw = stream.read(MAX_REQUEST_BYTES + 1)
    if len(raw) > MAX_REQUEST_BYTES:
        raise ValueError("LLM selection file is too large")
    obj = json.loads(raw)
    if type(obj) is not dict or set(obj) != {key} or type(obj[key]) is not list:
        raise ValueError("Invalid LLM selection file")
    return {key: file_scopes(obj[key]) if files else artifact_ids(obj[key])}


def selected_rows(con: sqlite3.Connection, ids: list[int]) -> list[dict[str, Any]]:
    keys = ",".join("?" for _ in ids)
    by_id = {r["id"]: r for r in _rows(con, f"SELECT {COLS} FROM artifacts WHERE id IN ({keys})", tuple(ids))}
    if set(by_id) != set(ids):
        raise ValueError("A selected artifact is no longer saved in the case")
    return [by_id[i] for i in ids]


def _registration(con: sqlite3.Connection, file: dict[str, Any]) -> str | None:
    if file["evidence_id"] is None:
        return None
    row = con.execute("SELECT path FROM evidence WHERE id=?", (file["evidence_id"],)).fetchone()
    if row is None or hashlib.sha256(row[0].encode("utf-8", "surrogatepass")).hexdigest() != file["image_path_key"]:
        raise ValueError("A selected file no longer belongs to the registered evidence")
    return str(row[0])


def known_hash(con: sqlite3.Connection, file: dict[str, Any]) -> dict[str, Any]:
    image = _registration(con, file)
    if image is None:
        return {}
    view = f"vss:{file['shadow']}" if file["shadow"] is not None else file["snapshot"]
    scope = Scope.of(image, file["partition"], file["volume"], view)
    row = con.execute("SELECT sha256, lists FROM known_files WHERE image=? AND partition=? AND volume=?"
                      " AND snapshot=? AND path=?", (*scope.key(), file["path"])).fetchone()
    if row is None:
        return {}
    return {"recorded_known_file_hash": row[0], "known_hash_lists": json.loads(row[1])}


def _origin_tuple(path: str, origin: dict[str, Any]) -> tuple[Any, ...]:
    return (path, origin.get("path_key"), *(origin.get(k) for k in _SCOPE_KEYS))


def file_rows(con: sqlite3.Connection, files: list[dict[str, Any]]) -> tuple[Iterator[dict[str, Any]], int]:
    """Only exact, scope-confirmed records, never match unscoped legacy rows by name."""
    paths = list(dict.fromkeys(f["path"] for f in files))
    binds = ",".join("?" for _ in paths)
    expected = {_origin_tuple(f["path"], {**f, "path_key": f["image_path_key"]}) for f in files}
    uncertain = con.execute("SELECT count(*) FROM artifacts "
                            f"WHERE source_path IN ({binds}) "
                            """AND (json_type(data,'$.scan_origin') IS NOT 'object'
                            OR json_type(data,'$.scan_origin.path_key') IS NOT 'text')""",
                            paths).fetchone()[0]

    def rows() -> Iterator[dict[str, Any]]:
        # Check the typed scope using values recorded by the disk scan, not by source-name similarity.
        # Enforce an exact registration even on snapshots with the same internal path.
        for r in _rows(con, f"SELECT {COLS} FROM artifacts WHERE source_path IN ({binds}) ORDER BY id", tuple(paths)):
            origin = r["data"].get("scan_origin")
            if (isinstance(origin, dict) and type(origin.get("path_key")) is str
                    and _integer(origin.get("partition")) and _integer(origin.get("volume"))
                    and (origin.get("evidence_id") is None or _integer(origin.get("evidence_id"), 1))
                    and (origin.get("snapshot") is None or type(origin.get("snapshot")) is str)
                    and (origin.get("shadow") is None or _integer(origin.get("shadow")))
                    and _origin_tuple(r["source_path"], origin) in expected):
                yield r

    return rows(), uncertain
