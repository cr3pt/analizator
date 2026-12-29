"""Binary log v4 shared by preview and scan. Offsets always refer to the original file."""
import struct
import zlib
from collections.abc import Iterator
from typing import Any
from uuid import UUID

from analizator.artifacts.mysql_rows import OPS, Reader, TableMap, changes, table_map
from analizator.preview.plugin import Source

MAGIC = b"\xfebin"
MAX_EVENT = 16 << 20
MAX_RECORDS = 100_000
HEADER = struct.Struct("<IBIIIH")


def _query(r: Reader, *, preview: bool) -> dict[str, Any]:
    thread, duration, n = r.uint(4), r.uint(4), r.uint(1)
    error = r.uint(2)
    r.take(r.uint(2))
    db = r.take(n).decode("utf-8", "replace")
    if r.uint(1):
        raise ValueError("unterminated database name")
    return {"database": db, "thread": thread, "duration_s": duration, "error_code": error,
            "sql": r.data[r.pos:r.pos + 8192 if preview else None].decode("utf-8", "replace"),
            "truncated": preview and len(r.data) - r.pos > 8192}


def _events(src: Source, errors: list[str], *, max_errors: int | None = 50) -> Iterator[dict[str, Any]]:
    preview = max_errors is not None
    if src.read(0, 4) != MAGIC:
        raise ValueError("not a MySQL/MariaDB binary log")
    if src.size == 4:
        errors.append("missing events after binlog header")
    offset, checksum, gtid = 4, False, ""
    tables: dict[int, TableMap] = {}
    # Amortize IPC reads for small events without loading an entire binlog.
    window, origin = b"", 0
    while offset < src.size:
        if offset + HEADER.size > origin + len(window):
            origin = offset
            window = src.read(offset, min(256 << 10, src.size - offset))
        pos = offset - origin
        head = window[pos:pos + HEADER.size]
        if len(head) != HEADER.size:
            errors.append(f"{offset}: truncated event header")
            return
        ts, code, server, size, _, flags = HEADER.unpack(head)
        start = offset
        if size < HEADER.size or size > src.size - start:
            errors.append(f"{start}: invalid or truncated event ({size} bytes)")
            return
        offset += size
        if preview and size > MAX_EVENT:
            errors.append(f"{start}: event exceeds {MAX_EVENT} bytes")
            return
        event = window[pos:pos + size]
        if len(event) < size:
            # Honor short transport windows without requesting a whole event at once.
            pieces = bytearray(event)
            while len(pieces) < size:
                part = src.read(start + len(pieces), min(1 << 20, size - len(pieces)))
                if not part:
                    break
                pieces.extend(part)
            event = bytes(pieces)
            del pieces
        if len(event) != size:
            errors.append(f"{start}: short read")
            return
        if code == 15:
            if size < 76 or event[19:21] != b"\x04\x00" or event[75] != HEADER.size:
                errors.append(f"{start}: unsupported format description")
                return
            checksum = size >= 81 and event[-5] == 1
            gtid = ""
            tables.clear()
        if checksum:
            # The server clears LOG_EVENT_BINLOG_IN_USE_F after closing the file.
            raw = memoryview(event)[:-4]
            if code == 15 and flags & 1:
                raw = bytes(raw[:17]) + bytes([raw[17] & 254]) + bytes(raw[18:])
            if size < 23 or zlib.crc32(raw) != int.from_bytes(event[-4:], "little"):
                errors.append(f"{start}: CRC32 mismatch, remaining events skipped")
                return
            del raw
        r = Reader(event[HEADER.size:-4] if checksum else event[HEADER.size:])
        del event
        base: dict[str, Any] = {"offset": start, "server_id": server, "event_type": code,
                                "time_ns": ts * 1_000_000_000 if ts else None, "gtid": gtid}
        try:
            if code == 15:
                yield {**base, "op": "FORMAT", "version": r.data[2:52].split(b"\0")[0].decode("ascii", "replace")}
            elif code in (33, 34, 162):
                tables.clear()
                if code == 162:
                    seq, domain = r.uint(8), r.uint(4)
                    gtid = f"{domain}-{server}-{seq}"
                else:
                    r.take(1)
                    sid, seq = UUID(bytes=r.take(16)), r.uint(8)
                    gtid = f"{sid}:{seq}" if code == 33 else "ANONYMOUS"
                yield {**base, "op": "GTID", "gtid": gtid}
            elif code == 2:
                query = _query(r, preview=preview)
                yield {**base, "op": "QUERY", **query}
                if query["sql"].strip().upper() in ("COMMIT", "ROLLBACK"):
                    tables.clear()
                    gtid = ""
            elif code == 19:
                tid = r.uint(6)
                tables.pop(tid, None)
                if preview and (len(tables) >= 512 or sum(len(t.types) for t in tables.values()) > 32768):
                    raise ValueError("too many active table maps")
                tables[tid] = table_map(r)
            elif code in OPS:
                tid = r.uint(6)
                if tid not in tables:
                    raise ValueError(f"missing table map {tid}")
                for row in changes(r, code, tables[tid], preview=preview):
                    yield {**base, "op": OPS[code], **row}
                if r.data[6] & 1:
                    tables.clear()
            elif code == 16:
                yield {**base, "op": "XID", "xid": r.uint(8)}
                tables.clear()
                gtid = ""
            elif code == 4:
                tables.clear()
                gtid = ""
            elif code not in (3, 5, 13, 14, 27, 29, 35, 160, 161, 163):
                errors.append(f"{start}: unsupported event type {code}")
                tables.clear()
                gtid = ""
        except (ValueError, IndexError, OverflowError) as exc:
            errors.append(f"{start}: event {code}: {exc}")
            tables.clear()
            gtid = ""
        if max_errors is not None and len(errors) >= max_errors:
            errors.append("too many errors, parsing stopped")
            return


def events(src: Source, errors: list[str], *, limit: int | None = MAX_RECORDS) -> Iterator[dict[str, Any]]:
    for n, event in enumerate(_events(src, errors, max_errors=50 if limit is not None else None)):
        if limit is not None and n >= limit:
            errors.append(f"limit of {limit} records reached")
            return
        yield event
