# FILE: src/analizator/preview/pagefile.py
"""Preview of pagefile.sys / swapfile.sys (T-053): strings and PE headers, one window per page."""
from collections.abc import Iterator

from analizator.plugins.standard import windows_pagefile as pf
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, Source

NAME = "pagefile"
WINDOW = 256 << 20
TOP = 500


def probe(head: bytes, name: str) -> int:
    return 90 if name.lower() in ("pagefile.sys", "swapfile.sys") else 0


def render(src: Source, opts: Options) -> Iterator[Block]:
    pages = max(1, -(-src.size // WINDOW))
    page = min(opts.page, pages - 1)
    st = pf.analyze(src.read, src.size, page * WINDOW, WINDOW)
    yield blocks.properties(src.name, [
        ("file size", src.size), ("window", f"{page * WINDOW}-{min(src.size, (page + 1) * WINDOW) - 1}"),
        ("4 KiB pages in window", st.pages), ("zero pages", st.zero_pages), ("PE headers", len(st.pe)),
        ("note", "swapped-out memory without page tables: strings are not tied to processes")])
    yield blocks.nav(page, pages, "256 MiB window")
    bad = [blocks.finding("medium", "command", v, f"offset {st.first[('command', v)]}")
           for v in st.found["command"] if pf.SUSPICIOUS.search(v)]
    if bad:
        yield blocks.findings("Suspicious command lines", bad)
    for cat in pf.CATEGORIES:
        c = st.found[cat]
        if c:
            yield blocks.table(f"{cat} ({len(c)} unique)", ["value", "count", "first offset"],
                               [[v, n, st.first[(cat, v)]] for v, n in c.most_common(TOP)], len(c) > TOP)
    if st.pe:
        cols = ["offset", "machine", "sections", "pe_timestamp", "dll", "characteristics"]
        yield blocks.table("PE headers (page-aligned MZ/PE)", cols, [[p[k] for k in cols] for p in st.pe])
