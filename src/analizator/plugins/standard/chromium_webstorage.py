# FILE: src/analizator/plugins/standard/chromium_webstorage.py
"""Detector `webstorage` (T-054c): Local Storage, Session Storage and IndexedDB of Chromium browsers
(Chrome, Edge, Brave, Opera, Vivaldi) and Electron apps (Slack, Teams, Discord, Signal, VS Code...).

A LevelDB directory is recognised by its place: `Local Storage/leveldb`, `Session Storage`,
`IndexedDB/<origin>.indexeddb.leveldb`. Every *.log/*.ldb in it is read in full (bounded by
MAX_FILE), so deleted and overwritten values still in the logs come back (`recovered`).
"""
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.artifacts import chromium_storage as cs
from analizator.artifacts.leveldb import LevelDBError, Record, is_db_file, iter_file
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "browser.webstorage"
MAX_FILE = 512 << 20
MAX_ITEMS = 200_000
_PROFILE = re.compile(r"^(Default|Profile \d+|Guest Profile|System Profile)$")
_SECRET = re.compile(r"token|passw|secret|session|auth|cookie|bearer|jwt|credential|api[_-]?key", re.I)


def store_kind(directory: str) -> str | None:
    d = directory.rstrip("/")
    if d.endswith("/Local Storage/leveldb"):
        return "localstorage"
    if d.endswith("/Session Storage"):
        return "sessionstorage"
    if d.endswith(".indexeddb.leveldb") and "/IndexedDB/" in d:
        return "indexeddb"
    return None


def app_name(directory: str) -> str:
    """'Google/Chrome (Default)', 'Slack', ... from the path above the storage directory."""
    parts = [p for p in directory.split("/") if p]
    for marker in ("Local Storage", "Session Storage", "IndexedDB"):
        if marker in parts:
            parts = parts[:parts.index(marker)]
            break
    if parts and _PROFILE.match(parts[-1]):
        owner = "/".join(parts[-3:-1]) if len(parts) >= 3 else (parts[-2] if len(parts) > 1 else "")
        return f"{owner} ({parts[-1]})"
    return parts[-1] if parts else ""


def _read_dir(fs: Any, files: list[FileEntry], errors: list[str]) -> list[Record]:
    out: list[Record] = []
    for e in sorted(files, key=lambda f: f.path):
        if e.size > MAX_FILE:
            errors.append(f"{e.path}: {e.size} bytes, over the {MAX_FILE} limit; skipped")
            continue
        def read(o: int, n: int, p: str = e.path) -> bytes:
            return bytes(fs.read(p, o, n))

        try:
            out.extend(iter_file(e.path, read, e.size, errors))
        except (LevelDBError, OSError) as exc:
            errors.append(f"{e.path}: {exc}")
    return out


def _artifact(item: cs.Item, directory: str, app: str) -> Artifact:
    data: dict[str, Any] = {"severity": "info", "app": app, "origin": item.origin, "key": item.key,
                            "value": item.value, "state": item.state, "recovered": item.recovered,
                            "seq": item.seq, "versions": item.versions, "store": directory}
    if item.extra:
        data.update({k: v for k, v in item.extra.items() if v is not None})
    if _SECRET.search(item.key):
        data["secret_like_key"] = True
    return Artifact(MODULE, item.kind if item.kind != "indexeddb" else "indexeddb_record", directory, None, data)


def scan_webstorage(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    dirs: dict[str, list[FileEntry]] = {}
    for e in entries:
        if e.kind != "file" or not is_db_file(e.path):
            continue
        parent = e.path.rsplit("/", 1)[0]
        if store_kind(parent):
            dirs.setdefault(parent, []).append(e)
    for directory, files in sorted(dirs.items()):
        kind = store_kind(directory)
        records = _read_dir(fs, files, errors)
        if kind == "localstorage":
            items = cs.local_storage(records)
        elif kind == "sessionstorage":
            items = cs.session_storage(records)
        else:
            items = cs.indexeddb(records, directory.rsplit("/", 1)[-1].removesuffix(".indexeddb.leveldb"))
        app = app_name(directory)
        for n, item in enumerate(items):
            if n >= MAX_ITEMS:
                errors.append(f"{directory}: only the first {MAX_ITEMS} items reported")
                break
            yield _artifact(item, directory, app)
