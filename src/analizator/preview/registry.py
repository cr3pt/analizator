"""Paged key/value preview for registry hives."""
from collections.abc import Iterator
from typing import Any

from analizator.artifacts.regf import Hive, display
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, PreviewError, Source
from analizator.timeutil import to_iso

NAME = "registry"
PAGE = 250


def probe(head: bytes, name: str) -> int:
    return 95 if head[:4] == b"regf" and len(head) >= 4096 else 0


def records(src: Source) -> Iterator[dict[str, Any]]:
    hive = Hive(src)
    for key in hive.keys():
        base = {"key": key.path, "offset": 4096 + key.offset, "time": to_iso(key.time) if key.time is not None else "",
                "dirty": hive.dirty}
        if key.count == 0:
            yield base
        for name, kind, value in hive.values(key):
            yield dict(base, name=name, type=kind, size=len(value), data=display(kind, value),
                       truncated=len(value) > (8192 if kind in (1, 2, 7) else 2048))


def render(src: Source, opts: Options) -> Iterator[Block]:
    start = opts.page * PAGE
    keys = ["key", "time", "offset", "name", "type", "size", "data", "truncated"]
    rows = []
    more = False
    try:
        for i, item in enumerate(records(src)):
            if i < start:
                continue
            if len(rows) == PAGE:
                more = True
                break
            rows.append([item.get(k) for k in keys])
    except ValueError as exc:
        if not rows:
            raise PreviewError(str(exc)) from exc
        yield blocks.error(str(exc))
    yield blocks.nav(opts.page, opts.page + 1 + int(more), "page")
    yield blocks.table("Registry (key last write UTC)", keys, rows)
