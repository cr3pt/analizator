# FILE: src/analizator/preview/sqlite_wal.py
"""Apply a SQLite -wal file to database bytes in memory (T-044i), the way SQLite would read it.

Only frames with the header's salts and a valid running checksum count, and only up to the
last commit frame; the evidence files are never written (the result lives in worker memory).
"""
import struct
from dataclasses import dataclass

WAL_MAGIC = (0x377F0682, 0x377F0683)


@dataclass(frozen=True, slots=True)
class WalResult:
    data: bytes
    frames: int  # frames applied (committed)
    ignored: int  # frames after the last commit or with a bad checksum/salt


def _checksum(data: bytes, big: bool, s0: int, s1: int) -> tuple[int, int]:
    words = struct.unpack((">" if big else "<") + f"{len(data) // 4}I", data)
    for i in range(0, len(words), 2):
        s0 = (s0 + words[i] + s1) & 0xFFFFFFFF
        s1 = (s1 + words[i + 1] + s0) & 0xFFFFFFFF
    return s0, s1


def frames(wal: bytes) -> tuple[int, list[tuple[int, int, bytes]]]:
    """(page size, [(page number, commit size, page bytes)]) of the valid frame chain; size 0 = not a WAL."""
    if len(wal) < 32:
        return 0, []
    magic, _, page_size, _, salt1, salt2, c0, c1 = struct.unpack(">8I", wal[:32])
    if magic not in WAL_MAGIC or page_size < 512 or page_size > 65536 or page_size & (page_size - 1):
        return 0, []
    big = magic & 1 == 1
    s = _checksum(wal[:24], big, 0, 0)
    if s != (c0, c1):
        return 0, []
    out = []
    frame = 24 + page_size
    for off in range(32, len(wal) - frame + 1, frame):
        pgno, commit, fs1, fs2, f0, f1 = struct.unpack(">6I", wal[off:off + 24])
        if (fs1, fs2) != (salt1, salt2) or pgno == 0:
            break
        s = _checksum(wal[off:off + 8] + wal[off + 24:off + frame], big, *s)
        if s != (f0, f1):
            break
        out.append((pgno, commit, wal[off + 24:off + frame]))
    return page_size, out


def apply_wal(db: bytes, wal: bytes, max_size: int) -> WalResult | None:
    page_size, chain = frames(wal)
    if not page_size:
        return None
    pages: dict[int, bytes] = {}
    committed: dict[int, bytes] = {}
    db_pages, applied = 0, 0
    for count, (pgno, commit, data) in enumerate(chain, 1):
        pages[pgno] = data
        if commit:
            committed.update(pages)
            pages.clear()
            db_pages, applied = commit, count
    if not committed:
        return WalResult(db, 0, len(chain))
    if db_pages * page_size > max_size:
        return None
    out = bytearray(db[:db_pages * page_size].ljust(db_pages * page_size, b"\0"))
    for pgno, data in committed.items():
        if pgno <= db_pages:
            out[(pgno - 1) * page_size:pgno * page_size] = data
    return WalResult(bytes(out), applied, len(chain) - applied)
