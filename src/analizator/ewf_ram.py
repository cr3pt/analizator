"""Broker for sandboxed EWF decoders. No decoded files or paths cross the sandbox."""
import base64
from collections import deque
from concurrent.futures import Future
from threading import Condition, Lock, Thread
from typing import Any

from analizator.contracts.types import Artifact
from analizator.diagnostics import event
from analizator.ipc.messages import MAX_FILE, ReadRequest
from analizator.worker.limits import Limits
from analizator.worker.open_progress import OpenProgress
from analizator.worker.tasks.ewf_ram import COMMAND, PIECE, TASK

Job = tuple[int, int, Future[bytes]]


class Decoders:
    def __init__(self, image: Any, count: int):
        self.source = image.handler()
        self.params = {"container": image.kind, "size": image.info().size}
        self.io = Lock()
        self.lock = Condition()
        self.jobs: deque[Job] = deque()
        self.closed = self.ready = False
        self.live = 0
        self.stop = OpenProgress()
        self.threads = [Thread(target=self._run, daemon=True) for _ in range(count)]

    def start(self) -> bool:
        with self.lock:
            for thread in self.threads:
                thread.start()
                self.live += 1
            self.lock.wait_for(lambda: self.ready or not self.live, timeout=60)
            return self.ready and self.live > 0

    def _run(self) -> None:
        lane = Lane(self)
        try:
            from analizator.worker.supervisor import run_worker

            limits = Limits(memory_bytes=2 << 30, cpu_seconds=None, wall_seconds=None, max_artifacts=None)
            with self.stop.track():
                result = run_worker(TASK, limits, lane, on_artifact=lane.accept, sandbox=True, params=self.params)
            if result.status != "ok":
                event("ewf_decoder_stop", reason=result.status)
        except Exception as exc:
            event("ewf_decoder_stop", reason=type(exc).__name__)
        finally:
            with self.lock:
                if lane.current:
                    lane.current[2].set_exception(OSError("EWF decoder interrupted"))
                self.live -= 1
                if not self.live:
                    self._drain()
                self.lock.notify_all()

    def _drain(self) -> None:
        while self.jobs:
            self.jobs.popleft()[2].set_exception(OSError("EWF decoders unavailable"))

    def read(self, start: int, length: int) -> bytes:
        result: Future[bytes] = Future()
        with self.lock:
            if self.closed or not self.live:
                raise OSError("EWF decoders unavailable")
            self.jobs.append((start, length, result))
            self.lock.notify_all()
        return result.result()

    def close(self) -> None:
        with self.lock:
            self.closed = True
            self._drain()
            self.lock.notify_all()
        self.stop.cancel()
        for thread in self.threads:
            if thread.ident is not None:
                thread.join()


class Lane:
    def __init__(self, pool: Decoders):
        self.pool = pool
        self.current: Job | None = None
        self.buffer = bytearray()

    def stat(self, index: int) -> int | None:
        return self.pool.source.stat(index)

    def __call__(self, req: ReadRequest) -> bytes:
        pool = self.pool
        if req.file != MAX_FILE:
            if pool.source.parallel_reads:
                return pool.source(req)
            with pool.io:
                return pool.source(req)
        if self.current or req.offset or req.length != COMMAND.size:
            raise OSError("invalid EWF command request")
        with pool.lock:
            pool.ready = True
            pool.lock.notify_all()
            pool.lock.wait_for(lambda: pool.closed or pool.jobs)
            if pool.closed:
                return b""
            self.current = pool.jobs.popleft()
            return COMMAND.pack(*self.current[:2])

    def accept(self, art: Artifact) -> None:
        if not self.current or art.module != TASK or art.source_path != "/":
            raise OSError("unexpected decoder reply")
        start, length, result = self.current
        offset = art.data.get("offset")
        if type(offset) is not int or offset != start + len(self.buffer):
            raise OSError("wrong EWF offset")
        if art.kind == "unreadable" and not self.buffer:
            self.current = None
            result.set_exception(OSError(f"unreadable EWF range {start}+{length}"))
            return
        payload = art.data.get("bytes")
        if art.kind != "bytes" or not isinstance(payload, str):
            raise OSError("invalid EWF data")
        piece = base64.b64decode(payload, validate=True)
        if len(piece) != min(PIECE, length - len(self.buffer)):
            raise OSError("incorrect EWF reply length")
        self.buffer.extend(piece)
        if len(self.buffer) == length:
            block = bytes(self.buffer)
            self.buffer.clear()
            self.current = None
            result.set_result(block)
