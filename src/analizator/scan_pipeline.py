"""Feed committed, unrecognized entries to isolated engines during classification."""
import json
import sqlite3
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ThreadPoolExecutor
from contextlib import contextmanager
from queue import Empty, Full, Queue
from typing import Any

from analizator.contracts.types import FileEntry
from analizator.ipc.messages import EntryMsg, decode, encode
from analizator.worker.open_progress import OpenProgress, current_progress


class Pipeline:
    """Only the calling thread touches the case, checkpoints and UI."""

    def __init__(self, db: sqlite3.Connection) -> None:
        self.db = db
        self.control = OpenProgress(parent=current_progress())
        self.inputs: dict[str, Queue[FileEntry | None]] = {}
        self.output: Queue[tuple[Callable[..., None], Any]] = Queue(128)
        self.jobs: list[Future[list[str]]] = []
        self.pending: list[FileEntry] = []
        self.spilled = False

    def stage(self, entry: FileEntry) -> None:
        self.pending.append(entry)
        # Read errors can postpone the next safe hash cursor indefinitely.
        if len(self.pending) >= 2048:
            if not self.spilled:
                self.db.execute("CREATE TEMP TABLE pending_dispatch (entry TEXT)")
                self.spilled = True
            self.db.executemany("INSERT INTO temp.pending_dispatch VALUES (?)",
                                ((json.dumps(encode(EntryMsg(e))),) for e in self.pending))
            self.pending.clear()

    def _entries(self) -> Iterator[FileEntry]:
        if self.spilled:
            for row, in self.db.execute("SELECT entry FROM temp.pending_dispatch ORDER BY rowid"):
                msg = decode(json.loads(row), frozenset({"entry"}))
                if not isinstance(msg, EntryMsg):
                    raise ValueError("invalid dispatch entry")
                yield msg.entry
            self.db.execute("DROP TABLE temp.pending_dispatch")
            self.spilled = False
        yield from self.pending
        self.pending.clear()

    def publish(self) -> None:
        for entry in self._entries():
            self._send(entry)
        self._drain()

    def _drain(self) -> None:
        while True:
            try:
                callback, value = self.output.get_nowait()
            except Empty:
                break
            callback(value)
        for job in self.jobs:
            if job.done():
                job.result()

    def _send(self, item: FileEntry | None) -> None:
        for channel in self.inputs.values():
            while True:
                try:
                    channel.put(item, timeout=0.05)
                    break
                except Full:
                    self._drain()

    def walk(self, name: str, emit: Callable[[FileEntry], None]) -> list[str]:
        progress = current_progress() or self.control
        while not progress.cancelled():
            try:
                entry = self.inputs[name].get(timeout=0.1)
            except Empty:
                continue
            if entry is None:
                return []
            emit(entry)
        raise RuntimeError("detector feed cancelled")

    def forward(self, callback: Callable[..., None]) -> Callable[[Any], None]:
        def post(value: Any) -> None:
            while not self.control.cancelled():
                try:
                    self.output.put((callback, value), timeout=0.1)
                    return
                except Full:
                    continue
            raise RuntimeError("detector output cancelled")

        return post

    @contextmanager
    def run(self, engines: dict[str, Callable[[], list[str]]], warnings: list[str]) -> Iterator[None]:
        def launch(engine: Callable[[], list[str]]) -> list[str]:
            with self.control.track():
                return engine()

        self.inputs = {name: Queue(256) for name in engines}
        with ThreadPoolExecutor(max_workers=len(engines)) as pool:
            try:
                self.jobs = [pool.submit(launch, engine) for engine in engines.values()]
                yield
                self._send(None)
                while not all(job.done() for job in self.jobs):
                    self._drain()
                    try:
                        callback, value = self.output.get(timeout=0.05)
                    except Empty:
                        continue
                    callback(value)
                self._drain()
                for job in self.jobs:
                    warnings.extend(job.result())
            finally:
                self.control.cancel()
