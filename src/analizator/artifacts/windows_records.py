"""Format-aware search and JSON-compatible record inspection inside the worker."""
import json
import math
import re
from collections.abc import Iterator
from typing import Any

from analizator.contracts.protocols import FileSystem
from analizator.contracts.types import Artifact
from analizator.plugins.standard.windows_activity import Source


def _records(src: Source, errors: list[str]) -> Iterator[tuple[str, dict[str, Any]]]:
    head = src.read(0, 64)
    if head.startswith(b"regf"):
        from analizator.preview.registry import records

        for item in records(src):
            yield "registry", item
    elif head.startswith(b"FILE"):
        from analizator.plugins.standard.ntfs_mft import _data, iter_records

        for idx, rec in iter_records(src.read, src.size, errors):
            if rec is not None:
                yield "mft", {**_data(rec), "index": idx, "names": [n.name for n in rec.names]}
    elif head[4:8] == b"\xef\xcd\xab\x89":
        from analizator.preview.ese_db import catalog, rows
        from analizator.preview.ese_pages import Pages, read_header

        pages = Pages(src, read_header(src))
        for table in catalog(pages):
            names = [c.name for c in table.columns]
            warnings: set[str] = set()
            try:
                for i, record in enumerate(rows(pages, table, None, warnings=warnings)):
                    values = {n: v.hex() if isinstance(v, bytes)
                              else str(v) if isinstance(v, float) and not math.isfinite(v) else v
                              for n, v in zip(names, record, strict=True)}
                    yield "ese", {"table": table.name, "row": i, "fields": values,
                                  "truncated": any(isinstance(v, str) and len(v) > 4096 for v in values.values())}
            finally:
                errors.extend(f"{src.name}: {table.name}: {w}; partial ESE results" for w in sorted(warnings))
    elif head.startswith(b"ElfFile\0"):
        from analizator.artifacts.evtx_file import iter_file

        for ev in iter_file(src.read, src.size, errors, src.name):
            yield "evtx", ev
    else:
        raise ValueError("expected EVTX, REGF, ESE or MFT")


def _texts(item: Any) -> Iterator[str]:
    if isinstance(item, dict):
        for name, value in item.items():
            yield str(name)
            yield from _texts(value)
    elif isinstance(item, list):
        for value in item:
            yield from _texts(value)
    elif item is not None:
        yield str(item)


def browse(fs: FileSystem, path: str, query: str, regex: bool, limit: int,
           errors: list[str]) -> Iterator[Artifact]:
    try:
        pattern = re.compile(query if regex else re.escape(query), re.I) if query else None
    except re.error as exc:
        raise ValueError("invalid regular expression") from exc
    src = Source(fs, path, fs.stat(path).size)
    found = 0
    for kind, data in _records(src, errors):
        if pattern and not any(pattern.search(text) for text in _texts(data)):
            continue
        if found >= limit:
            errors.append("record output truncated at --limit")
            break
        if kind == "ese" and data["truncated"]:
            # Match the entire record first. Keep the output preview bounded and
            # locate hits outside the preview in the original text/hex string.
            fields = data["fields"]
            offsets = {}
            for name, value in fields.items():
                if isinstance(value, str) and len(value) > 4096:
                    if pattern and (match := pattern.search(value)):
                        offsets[name] = match.start()
                    fields[name] = value[:4096]
            if offsets:
                data["match_offsets_chars"] = offsets
        if len(json.dumps(data)) > 512 * 1024:
            errors.append(f"{path}: oversized {kind} record omitted at {data.get('table', '')} row {data.get('row', '?')}")
            continue
        found += 1
        yield Artifact("windows.records", kind, path, None, data)
