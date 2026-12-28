# FILE: src/analizator/plugins/standard/macos_trash.py
"""macOS Trash (T-030): items in ~/.Trash, /private/var/root/.Trash and /.Trashes/<uid>.

Each direct child of a Trash folder is a `trash_item`; the folder's .DS_Store supplies the
"Put Back" location (ptbL = original folder relative to the volume root, ptbN = original name).
Names known only from .DS_Store (item no longer in the Trash, e.g. emptied) are reported with
present=False. Deleted (unallocated) children are reported with allocated=False. The timestamp is
the inode change time, which on macOS approximates the moment the item was moved to the Trash.
"""
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING

from analizator.contracts.types import Artifact, FileEntry
from analizator.plugins.standard.macos_dsstore import MAX_FILE, DsStoreError, put_back

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.trash"
MAX_ITEMS = 100_000
_TRASH = re.compile(r"^(?:/Users/(?P<user>[^/]+)/\.Trash|/private/var/root/\.Trash|/\.Trashes/(?P<uid>\d+))$")


def trash_owner(folder: str) -> tuple[str | None, int | None] | None:
    """(user name, uid) if `folder` is a Trash folder, else None."""
    m = _TRASH.match(folder)
    if m is None:
        return None
    if m["uid"]:
        return None, int(m["uid"])
    return (m["user"] or "root"), (0 if not m["user"] else None)


def original_path(loc: str | None, name: str | None) -> str | None:
    if loc is None and name is None:
        return None
    folder = "/" + (loc or "").strip("/")
    return folder.rstrip("/") + "/" + name if name else folder


def _put_back(fs: FileSystem, ds: FileEntry | None, errors: list[str]) -> dict[str, tuple[str | None, str | None]]:
    if ds is None:
        return {}
    try:
        return put_back(fs.read(ds.path, 0, min(ds.size, MAX_FILE + 1)))
    except (OSError, DsStoreError) as exc:
        errors.append(f"{ds.path}: {exc}")
        return {}


def _item(folder: str, name: str, e: FileEntry | None, pb: tuple[str | None, str | None] | None) -> Artifact:
    user, uid = trash_owner(folder) or (None, None)
    loc, orig = pb or (None, None)
    data: dict[str, object] = {
        "severity": "info", "trash": folder, "name": name, "user": user, "uid": uid,
        "present": e is not None, "original_path": original_path(loc, orig),
    }
    if e is not None:
        data.update(kind=e.kind, size=e.size, allocated=e.allocated, mtime_ns=e.mtime_ns, btime_ns=e.btime_ns)
    ts = e.ctime_ns if e is not None else None
    return Artifact(MODULE, "trash_item", f"{folder}/{name}", ts, data)


def scan_trash(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    found: dict[str, dict[str, FileEntry]] = {}
    stores: dict[str, FileEntry] = {}
    total = 0
    for e in entries:
        folder, _, name = e.path.rpartition("/")
        if not name or trash_owner(folder) is None:
            continue
        if name == ".DS_Store":
            if e.kind == "file" and e.allocated:
                stores[folder] = e
            continue
        total += 1
        if total > MAX_ITEMS:
            errors.append(f"trash: limit of {MAX_ITEMS} items reached")
            break
        seen = found.setdefault(folder, {})
        if name not in seen or (e.allocated and not seen[name].allocated):
            seen[name] = e
    for folder in sorted(set(found) | set(stores)):
        pb = _put_back(fs, stores.get(folder), errors)
        items = found.get(folder, {})
        for name in sorted(set(items) | set(pb)):
            if "/" in name or name in ("", ".", ".."):
                continue
            yield _item(folder, name, items.get(name), pb.get(name))
