# FILE: src/analizator/plugins/standard/macos_spotlight.py
"""Spotlight detector (T-029b): one `spotlight_item` per metadata item of a store.db.

Tables kept in dbStr-N.map files next to the store (macOS 10.15+) are read from there (T-029c).
Paths are rebuilt from parent identifiers and _kMDItemFileName (the volume root is "/").
Two passes over the store keep memory bounded: names first, then the items themselves.
Dates are Cocoa (seconds since 2001-01-01 UTC); the artifact time is last use, else content
modification, else the record's last update.
"""
import re
from collections.abc import Iterable, Iterator
from typing import TYPE_CHECKING, Any

from analizator.artifacts.macos_spotlight_format import Item, SpotlightError, Store
from analizator.artifacts.macos_spotlight_maps import MapFiles, MapLoader
from analizator.contracts.types import Artifact, FileEntry

if TYPE_CHECKING:
    from analizator.contracts.protocols import FileSystem

MODULE = "macos.spotlight"
MAX_FILE = 768 << 20
MAX_ITEMS = 2_000_000
MAX_DEPTH = 256
COCOA = 978_307_200
ROOT_PARENT = (1 << 64) - 1
ROOT_INODE = 2  # item identifiers are inode numbers; 2 = root folder on APFS and HFS+
MAX_MAP_FILE = 256 << 20
STORE = re.compile(r"/(?:\.Spotlight-V100/Store-V2/[^/]+|private/var/db/Spotlight-V100/[^/]+/Store-V2/[^/]+|"
                   r"index\.spotlightV3)/\.?store\.db$")
_DATES = {"kMDItemContentCreationDate": "content_created_ns", "kMDItemContentModificationDate": "content_modified_ns",
          "kMDItemDateAdded": "added_ns", "kMDItemLastUsedDate": "last_used_ns", "kMDItemDownloadedDate": "downloaded_ns",
          "_kMDItemCreationDate": "created_ns", "kMDItemUsedDates": "used_ns"}
_KEEP = {"kMDItemDisplayName": "display_name", "kMDItemContentType": "content_type", "kMDItemKind": "kind",
         "kMDItemLogicalSize": "size", "kMDItemUseCount": "use_count", "kMDItemWhereFroms": "where_froms",
         "_kMDItemOwnerUserID": "owner_uid", "kMDItemCFBundleIdentifier": "bundle_id", "kMDItemAuthors": "authors",
         "kMDItemTitle": "title", "kMDItemUserTags": "user_tags", "kMDItemComment": "comment"}


def cocoa_ns(v: Any) -> int | None:
    if isinstance(v, list):
        v = max((x for x in v if isinstance(x, float)), default=None)
    if not isinstance(v, float) or not -1e10 < v < 1e10:
        return None
    return int((v + COCOA) * 1_000_000_000)


def _clip(v: Any) -> Any:
    if isinstance(v, str):
        return v[:1000]
    if isinstance(v, list):
        return [_clip(x) for x in v[:50]]
    return v if isinstance(v, int | float | bool) or v is None else None


def paths(names: dict[int, tuple[int, str]]) -> Iterator[tuple[int, str]]:
    cache: dict[int, str] = {}
    for ident in names:
        chain: list[int] = []
        cur = ident
        while cur in names and cur not in cache and len(chain) < MAX_DEPTH:
            chain.append(cur)
            parent = names[cur][0]
            if parent == cur:
                break
            cur = parent
        base = cache.get(cur, "")
        for node in reversed(chain):
            parent = names[node][0]
            if parent in names:
                base = base.rstrip("/") + "/" + names[node][1]
            elif parent == ROOT_PARENT:  # the volume root itself
                base = "/"
            elif parent == ROOT_INODE:  # stores from macOS 10.15+ may not index the root folder
                base = "/" + names[node][1]
            else:  # parent not in the store
                base = f"<missing {parent}>/{names[node][1]}"
            cache[node] = base
        yield ident, cache[ident]


def to_artifact(source: str, item: Item, path: str | None) -> Artifact:
    a = item.attrs
    data: dict[str, Any] = {"severity": "info", "id": item.identifier, "parent_id": item.parent_identifier,
                            "name": _clip(a.get("_kMDItemFileName")), "path": path,
                            "record_updated_ns": item.last_updated_us * 1000 or None}
    data.update({name: _clip(a[k]) for k, name in _KEEP.items() if k in a})
    data.update({name: cocoa_ns(a[k]) for k, name in _DATES.items() if k in a})
    ts = data.get("last_used_ns") or data.get("content_modified_ns") or data["record_updated_ns"]
    return Artifact(MODULE, "spotlight_item", source, ts, data)


def scan_spotlight(fs: FileSystem, entries: Iterable[FileEntry], errors: list[str]) -> Iterator[Artifact]:
    for e in entries:
        if e.kind != "file" or not e.allocated or not STORE.search(e.path):
            continue
        try:
            if e.size > MAX_FILE:
                raise OSError(f"{e.size} bytes exceeds {MAX_FILE}")
            store = Store(fs.read(e.path, 0, e.size), _map_loader(fs, e.path))
            yield from _items(store, e.path, errors)
        except (OSError, SpotlightError) as exc:
            errors.append(f"{e.path}: {exc}")


def _map_loader(fs: FileSystem, store_path: str) -> MapLoader:
    """Reads dbStr-N.map.* beside the store, only for tables the store does not hold itself (T-029c)."""
    base = store_path.rsplit("/", 1)[0]

    def read(path: str) -> bytes:
        size = fs.stat(path).size
        if size > MAX_MAP_FILE:
            raise OSError(f"{path}: {size} bytes exceeds {MAX_MAP_FILE}")
        return fs.read(path, 0, size)

    def load(n: int) -> MapFiles:
        h, o, d = (read(f"{base}/dbStr-{n}.map.{part}") for part in ("header", "offsets", "data"))
        return h, o, d

    return load


def _items(store: Store, source: str, errors: list[str]) -> Iterator[Artifact]:
    names: dict[int, tuple[int, str]] = {}
    for n, item in enumerate(store.items([])):
        if n >= MAX_ITEMS:
            errors.append(f"{source}: limit of {MAX_ITEMS} items reached")
            break
        names[item.identifier] = (item.parent_identifier, str(item.attrs.get("_kMDItemFileName") or ""))
    full = dict(paths(names))
    errs: list[str] = []
    for n, item in enumerate(store.items(errs)):
        if n >= MAX_ITEMS:
            break
        if item.identifier > 1:  # 1 = store metadata record
            yield to_artifact(source, item, full.get(item.identifier))
    errors.extend(f"{source}: {m}" for m in errs[:50])
