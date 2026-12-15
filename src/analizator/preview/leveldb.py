# FILE: src/analizator/preview/leveldb.py
"""Preview of one LevelDB file (T-054d): *.log and *.ldb/*.sst records with seq, put/delete, key, value.

Keys and values are shown as text where they decode (DOM storage strings, UTF-8), else as hex.
Deletions and older versions stay visible: the analyst sees the file's history, not just the live view.
"""
from collections.abc import Iterator

from analizator.artifacts import leveldb
from analizator.artifacts.chromium_storage import storage_string
from analizator.preview import blocks
from analizator.preview.blocks import Block
from analizator.preview.plugin import Options, PreviewError, Source

NAME = "leveldb"
ROWS = 5000
SHOW = 300


def probe(head: bytes, name: str) -> int:
    if not leveldb.is_db_file(name):
        return 0
    if name.lower().endswith(".log"):
        return 85 if len(head) >= 7 and head[6] in (1, 2) else 0
    return 85  # tables are confirmed by their footer magic in render


def _show(b: bytes | None) -> str:
    if b is None:
        return ""
    if b[:1] == b"_" and b"\x00" in b:  # Chromium Local Storage key: _<origin>\0<storage string>
        origin, _, rest = b[1:].partition(b"\x00")
        return f"{origin.decode('utf-8', 'replace')} {storage_string(rest)}"[:SHOW]
    if b[:1] in (b"\x00", b"\x01") and len(b) > 1:
        s = storage_string(b)
        if s.isprintable():
            return s[:SHOW]
    try:
        s = b.decode("utf-8")
        if s.isprintable():
            return s[:SHOW]
    except UnicodeDecodeError:
        pass
    return b[:SHOW // 2].hex(" ") + (" …" if len(b) > SHOW // 2 else "")


def render(src: Source, opts: Options) -> Iterator[Block]:
    if src.size > opts.max_bytes * 8:
        raise PreviewError(f"LevelDB file of {src.size} bytes is over the preview limit")
    errors: list[str] = []
    try:
        recs = list(leveldb.iter_file(src.name, src.read, src.size, errors))
    except leveldb.LevelDBError as exc:
        raise PreviewError(f"not a LevelDB file: {exc}") from exc
    pages = max(1, -(-len(recs) // ROWS))
    page = min(opts.page, pages - 1)
    deletes = sum(r.deleted for r in recs)
    yield blocks.properties(src.name, [("kind", "write-ahead log" if src.name.lower().endswith(".log") else "table"),
                                       ("records", len(recs)), ("deletions", deletes),
                                       ("sequence range", f"{min((r.seq for r in recs), default=0)}-"
                                                          f"{max((r.seq for r in recs), default=0)}")])
    yield blocks.nav(page, pages, f"{ROWS} records")
    rows = [[r.seq, "delete" if r.deleted else "put", _show(r.key), "" if r.value is None else len(r.value),
             _show(r.value), r.offset] for r in recs[page * ROWS:(page + 1) * ROWS]]
    yield blocks.table("Records", ["seq", "op", "key", "value bytes", "value", "offset"], rows)
    if errors:
        yield blocks.findings("Damaged parts", [blocks.finding("info", "leveldb", e) for e in errors[:50]])
