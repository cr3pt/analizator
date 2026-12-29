"""Bounded file decision telemetry; only the case writer persists these observations."""
import sqlite3
from collections.abc import Callable
from threading import Lock
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.file_scan_history import Record, State, write
from analizator.ipc.messages import EntryMsg, decode, encode

KIND = "file_history"
BATCH = 32
MAX_PENDING = 65536


class Trace:
    def __init__(self, emit: Callable[[dict[str, Any]], None]) -> None:
        self.emit = emit
        self.rows: list[list[Any]] = []

    def record(self, entry: FileEntry, *, file_type: str | None = None, detector: str | None = None,
               state: State | None = None, reason: str | None = None) -> None:
        if entry.kind != "file" or entry.path == "/":
            return
        self.rows.append([encode(EntryMsg(entry)), file_type, detector, state, reason])
        if len(self.rows) >= BATCH:
            self.flush()

    def flush(self) -> None:
        if self.rows:
            self.emit({"rows": self.rows})
            self.rows = []


def unpack(data: dict[str, Any], allowed: frozenset[str]) -> list[Record]:
    rows = data.get("rows")
    if set(data) != {"rows"} or type(rows) is not list or not 1 <= len(rows) <= BATCH:
        raise ValueError("invalid file history batch")
    records = []
    for row in rows:
        if type(row) is not list or len(row) != 5 or type(row[0]) is not dict:
            raise ValueError("invalid file history entry")
        msg = decode(row[0], frozenset({"entry"}))
        file_type, detector, state, reason = row[1:]
        if (not isinstance(msg, EntryMsg) or msg.entry.kind != "file" or msg.entry.path == "/"
                or any(v is not None and type(v) is not str for v in row[1:])
                or (detector is not None and detector not in allowed)):
            raise ValueError("invalid file history route")
        records.append(Record(msg.entry, file_type, detector, state, reason))
    return records


class Buffer:
    def __init__(self, db: Any, run_id: str) -> None:
        self.db, self.run_id = db, run_id
        self.pending: list[Record] = []
        self.in_flight = 0
        self.lock = Lock()
        self.classified = 0

    def add(self, rows: list[Record]) -> None:
        # Worker threads never use the SQLite Case connection.
        with self.lock:
            if self.in_flight + len(self.pending) + len(rows) > MAX_PENDING:
                raise ValueError("too many queued file history observations")
            self.pending.extend(rows)
            self.classified += sum(row.detector == "signatures" and row.state == "checked" for row in rows)

    def drain(self, *, force: bool = False) -> None:
        with self.lock:
            if not self.pending or (not force and len(self.pending) < 256):
                return
            if self.in_flight:
                raise RuntimeError("concurrent file history writer")
            rows, self.pending = self.pending, []
            self.in_flight = len(rows)
        restore = False
        try:
            write(self.db, self.run_id, rows)
        except (sqlite3.Error, KeyboardInterrupt):
            restore = True
            raise
        finally:
            with self.lock:
                if restore:
                    # SQLite can reject a temporary writer lock; preserve the
                    # earlier decisions before any concurrently arrived rows.
                    self.pending = rows + self.pending
                self.in_flight = 0
