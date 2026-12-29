"""One scan, immutable logical blocks. No evidence-derived data is persisted."""
import multiprocessing
import os
import stat
from collections import OrderedDict
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ProcessPoolExecutor
from contextlib import contextmanager
from dataclasses import dataclass
from threading import Condition, Thread
from typing import Any

from analizator.diagnostics import event
from analizator.imageio.raw import RawImage
from analizator.scan_resources import available_memory, reserve_image

BLOCK = 8 << 20
GIB = 1 << 30


@dataclass(frozen=True)
class Plan:
    logical: int
    capacity: int
    loaders: int


def plan(logical: int, available: int, cpus: int) -> Plan:
    # Preserve room for parser processes, queues, and decoder scratch inside the 80% target.
    budget = max(0, available) * 4 // 5
    usable = max(0, budget - max(2 * GIB, budget // 3))
    if logical <= 0 or logical > usable:
        return Plan(logical, 0, 0)
    return Plan(logical, logical, min(4, max(2, cpus - 1), (logical + BLOCK - 1) // BLOCK))


def identity(st: os.stat_result) -> tuple[int, ...]:
    return st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns


def _raw(path: str, expected: tuple[int, ...], start: int, length: int) -> bytes:
    # Spawned processes open independent read-only handles, including on Windows.
    with open(path, "rb", buffering=0) as src:
        if identity(os.fstat(src.fileno())) != expected:
            raise OSError("RAW source changed before block read")
        src.seek(start)
        data = src.read(length)
        if identity(os.fstat(src.fileno())) != expected:
            raise OSError("RAW source changed during block read")
        return data


class Blocks:
    def __init__(self, config: Plan, read: Callable[[int, int], bytes], first: int = 0):
        self.plan, self.read = config, read
        self.lock = Condition()
        self.blocks: OrderedDict[int, bytes] = OrderedDict()
        self.waiting: dict[int, Future[bytes]] = {}
        self.urgent: OrderedDict[int, None] = OrderedDict()
        self.closed = False
        self.used = self.hits = self.loaded = self.failures = 0
        count = (config.logical + BLOCK - 1) // BLOCK
        self.order = iter((first // BLOCK + i) % count for i in range(count))
        self.threads: list[Thread] = []

    def start(self) -> None:
        for i in range(self.plan.loaders):
            thread = Thread(target=self._load, name=f"image-loader-{i}", daemon=True)
            thread.start()
            self.threads.append(thread)

    def _next(self) -> int | None:
        with self.lock:
            while not self.closed:
                if self.urgent:
                    return self.urgent.popitem(last=False)[0]
                index = next(self.order, None)
                if index is None:
                    self.lock.wait()
                elif index not in self.blocks and index not in self.waiting:
                    self.waiting[index] = Future()
                    return index
        return None

    def _load(self) -> None:
        while (index := self._next()) is not None:
            start = index * BLOCK
            size = min(BLOCK, self.plan.logical - start)
            try:
                data = self.read(start, size)
                if not isinstance(data, bytes) or len(data) != size:
                    raise OSError(f"short logical image read at {start}, expected {size} bytes")
            except Exception as exc:
                with self.lock:
                    self.failures += 1
                    self.waiting.pop(index).set_exception(exc)
                continue
            with self.lock:
                self.blocks[index] = data
                self.loaded += size
                self.used += size
                self.waiting.pop(index).set_result(data)

    def block(self, index: int) -> bytes:
        with self.lock:
            if self.closed:
                raise OSError("image cache closed")
            data = self.blocks.get(index)
            if data is not None:
                self.hits += 1
                return data
            if index not in self.waiting:
                self.waiting[index] = Future()
                self.urgent[index] = None
                self.lock.notify()
            pending = self.waiting[index]
        return pending.result()

    def read_at(self, offset: int, length: int) -> bytes:
        if min(offset, length) < 0 or offset + length > self.plan.logical:
            raise ValueError("outside logical image")
        pieces = []
        while length:
            index, pos = divmod(offset, BLOCK)
            n = min(length, BLOCK - pos)
            pieces.append(self.block(index)[pos:pos + n])
            offset += n
            length -= n
        return b"".join(pieces)

    def close(self) -> None:
        with self.lock:
            self.closed = True
            for index in self.urgent:
                self.waiting.pop(index).set_exception(OSError("image cache closed"))
            self.urgent.clear()
            self.lock.notify_all()
        for thread in self.threads:
            thread.join()
        self.blocks.clear()
        event("image_ram_end", loaded=self.loaded, hits=self.hits, failed_blocks=self.failures)


@contextmanager
def scan_ram(fs: Any) -> Iterator[None]:
    img = fs._img
    if type(img) is not RawImage or not stat.S_ISREG(img.stat().st_mode):
        yield
        return
    info = img.info()
    try:
        available = available_memory()
    except (ImportError, OSError):
        available = 0
    config = plan(info.size, available, os.process_cpu_count() or 1)
    event("image_ram", logical=info.size, available=available, capacity=config.capacity, loaders=config.loaders)
    if not config.capacity:
        yield
        return
    origin = identity(img.stat())
    with (reserve_image(available, config.capacity),
          ProcessPoolExecutor(config.loaders, mp_context=multiprocessing.get_context("spawn")) as pool):
        def read(start: int, length: int) -> bytes:
            return pool.submit(_raw, info.path, origin, start, length).result()

        cache = Blocks(config, read, fs._part.offset)
        try:
            cache.start()
            fs._scan_blocks = cache
            yield
        finally:
            fs._scan_blocks = None
            cache.close()
