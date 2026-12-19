# FILE: src/analizator/preview/plugin.py
"""Preview plugin contract and registry (T-044a). Imported in the worker only.

A plugin module exposes NAME, probe(head, name) -> int (0 = cannot, 100 = certain) and
render(src, opts) -> Iterator[Block]. Modules are imported lazily, so a decoder (Pillow, pypdf, ...)
is loaded only in the sandboxed worker that previews a matching file.
"""
import importlib
from dataclasses import dataclass
from typing import Any, Protocol

HEAD = 64 * 1024
# Order breaks ties: the first plugin with the highest score wins.
REGISTRY: dict[str, str] = {
    "image": "analizator.preview.image",
    "pdf": "analizator.preview.pdf",
    "olm": "analizator.preview.olm",
    "office": "analizator.preview.ooxml",
    "sqlite": "analizator.preview.sqlite",
    "sqldump": "analizator.preview.sqldump",
    "ese": "analizator.preview.ese",
    "mysql": "analizator.preview.mysql",
    "mail": "analizator.preview.mail",
    "ole": "analizator.preview.ole",
    "pst": "analizator.preview.pst",
    "rtf": "analizator.preview.rtf",
    "ntfs": "analizator.preview.ntfs",
    "pagefile": "analizator.preview.pagefile",
    "leveldb": "analizator.preview.leveldb",
    "evtx": "analizator.preview.evtx",
    "registry": "analizator.preview.registry",
    "text": "analizator.preview.text",
}


class Source(Protocol):
    """One file of the evidence, read-only, random access, never a path on the host."""

    name: str
    size: int

    def read(self, offset: int, length: int) -> bytes: ...

    # optional: def sibling(self, suffix: str) -> Source | None  (e.g. "-wal" next to a database)
    # optional: def neighbor(self, name: str) -> Source | None  (file of the same directory: .frm)


@dataclass(frozen=True, slots=True)
class Options:
    page: int = 0
    max_bytes: int = 64 << 20  # bytes of the file a plugin may load
    offset: int = 0  # first row of a database view (T-051a)
    query: str = ""  # analyst's read-only SELECT for database plugins; mail: NOLIST; others ignore it


NOLIST = "nolist"  # mail plugins (mbox, PST/OST): skip the message table, render only the message (T-055c)


class PreviewError(ValueError):
    """The file cannot be previewed safely (too big, unsupported, malformed)."""


class Plugin(Protocol):
    NAME: str

    def probe(self, head: bytes, name: str) -> int: ...

    def render(self, src: Source, opts: Options) -> Any: ...


def load(name: str) -> Plugin:
    if name not in REGISTRY:
        raise PreviewError(f"unknown preview plugin {name!r}")
    mod: Any = importlib.import_module(REGISTRY[name])
    return mod  # type: ignore[no-any-return]


def choose(head: bytes, name: str) -> Plugin | None:
    best: tuple[int, Plugin | None] = (0, None)
    for key in REGISTRY:
        try:
            plugin = load(key)
        except ImportError:  # optional decoder not installed
            continue
        score = plugin.probe(head, name)
        if score > best[0]:
            best = (score, plugin)
    return best[1]


def read_all(src: Source, opts: Options) -> bytes:
    if src.size > opts.max_bytes:
        raise PreviewError(f"file is {src.size} bytes, preview limit is {opts.max_bytes}")
    chunks, off = [], 0
    while off < src.size:
        data = src.read(off, min(1 << 20, src.size - off))
        if not data:
            break
        chunks.append(data)
        off += len(data)
    return b"".join(chunks)
