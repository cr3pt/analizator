"""One scan, immutable logical blocks. No evidence-derived data is persisted."""
import multiprocessing
import os
import stat
from collections import OrderedDict
from collections.abc import Callable, Iterator
from concurrent.futures import Future, ProcessPoolExecutor
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass
from threading import Condition, Event, Thread
from typing import Any

from analizator.diagnostics import event
from analizator.imageio.raw import RawImage
from analizator.native_core import kernel
from analizator.scan_resources import available_memory, reserve_image

_join_blocks = kernel("join_blocks")
_read_raw = kernel("read_raw")
_image_plan = kernel("image_plan")
_queue = kernel("ReadQueue")
BLOCK = 8 << 20
GIB = 1 << 30


@dataclass(frozen=True)
class Plan:
    logical: int
    capacity: int
    loaders: int
    compact: bool = False

    def reservation(self, available: int, engine_reserve: int = 0) -> int:
        """Charge image and compact-mode headroom before any parser pool is sized."""
        if not self.compact:
            return self.capacity
        budget = available * 4 // 5
        # Leave space for the two loaders, IPC copies and native decoder scratch.
        charge = self.capacity + (512 << 20)
        return charge if engine_reserve else max(charge, budget - available // 4)


def plan(logical: int, available: int, cpus: int, *, engine_reserve: int = 0) -> Plan:
    if _image_plan and logical >= 0:
        from analizator.parallel_digests import LANE_RESERVE, MIN_LANE_MEMORY, STRUCTURAL_RESERVE

        structural = 2 * (MIN_LANE_MEMORY + LANE_RESERVE + STRUCTURAL_RESERVE)
        return Plan(logical, *_image_plan(logical, max(0, available), max(1, cpus), engine_reserve, BLOCK, structural))
    # Preserve room for parser processes, queues, and decoder scratch inside the 80% target.
    budget = max(0, available) * 4 // 5
    # If possible leave two structural parser slots alongside both engines.
    if engine_reserve:
        from analizator.parallel_digests import LANE_RESERVE, MIN_LANE_MEMORY, STRUCTURAL_RESERVE

        mixed = engine_reserve + 2 * (MIN_LANE_MEMORY + LANE_RESERVE + STRUCTURAL_RESERVE)
        if mixed + 8 * BLOCK <= budget:
            engine_reserve = mixed
    usable = max(0, budget - max(2 * GIB, budget // 3, engine_reserve))
    # Prefer a complete image when it needs at least a third of available RAM.
    # Keep 4 GiB for loaders and analysis even when the image almost fits.
    headroom = max(4 * GIB, engine_reserve + (512 << 20))
    if logical > 0 and available <= 3 * logical and logical + headroom <= budget:
        return Plan(logical, logical, min(2, (logical + BLOCK - 1) // BLOCK), compact=True)
    if logical <= 0 or (logical > usable and usable < 8 * BLOCK):
        return Plan(logical, 0, 0)
    capacity = logical if logical <= usable else usable // BLOCK * BLOCK
    return Plan(logical, capacity, min(4, max(2, cpus - 1), (logical + BLOCK - 1) // BLOCK))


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


class _ReadQueue:
    """Reference scheduler, including circular full prefetch and rolling demand windows."""

    def __init__(self, count: int, ahead: int, first: int):
        self.count, self.ahead = count, ahead
        self.urgent: OrderedDict[int, None] = OrderedDict()
        self.end = min(count, first + ahead)
        self.order = iter(range(first, self.end)) if ahead else iter((first+i) % count for i in range(count))

    def follow(self, index: int) -> bool:
        if self.ahead and (index >= self.end - 1 or index < self.end - self.ahead - 1):
            self.end = min(self.count, index + 1 + self.ahead)
            self.order = iter(range(index + 1, self.end))
            return True
        return False

    def push(self, index: int) -> None:
        self.urgent[index] = None

    def take(self) -> tuple[int | None, bool]:
        if self.urgent:
            return self.urgent.popitem(last=False)[0], True
        return next(self.order, None), False

    def drain(self) -> list[int]:
        indices = list(self.urgent)
        self.urgent.clear()
        self.order = iter(())
        return indices


class Blocks:
    def __init__(self, config: Plan, read: Callable[[int, int], bytes], first: int = 0):
        self.plan, self.read = config, read
        self.lock = Condition()
        self.blocks: OrderedDict[int, bytes] = OrderedDict()
        self.waiting: dict[int, Future[bytes]] = {}
        self.closed = False
        self.unreadable: set[tuple[int, int]] = set()
        self.logical_retry: Callable[[int, int], bytes] | None = None
        self.used = self.hits = self.loaded = self.failures = 0
        count = (config.logical + BLOCK - 1) // BLOCK
        self.evictions = 0
        self.ahead = min(config.loaders * 2, config.capacity // BLOCK // 4) if config.capacity < config.logical else 0
        self.count = count
        self.queue = (_queue or _ReadQueue)(count, self.ahead, first // BLOCK)
        self.threads: list[Thread] = []

    def start(self) -> None:
        for i in range(self.plan.loaders):
            thread = Thread(target=self._load, name=f"image-loader-{i}", daemon=True)
            thread.start()
            self.threads.append(thread)

    def _next(self) -> int | None:
        with self.lock:
            while not self.closed:
                index, urgent = self.queue.take()
                if urgent:
                    return index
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
                while self.used + size > self.plan.capacity and self.blocks:
                    self.used -= len(self.blocks.popitem(last=False)[1])
                    self.evictions += 1
                self.blocks[index] = data
                self.loaded += size
                self.used += size
                self.waiting.pop(index).set_result(data)

    def block(self, index: int) -> bytes:
        with self.lock:
            if self.closed:
                raise OSError("image cache closed")
            if self.ahead and self.queue.follow(index):
                self.lock.notify_all()
            data = self.blocks.get(index)
            if data is not None:
                self.blocks.move_to_end(index)
                self.hits += 1
                return data
            if index not in self.waiting:
                self.waiting[index] = Future()
                self.queue.push(index)
                self.lock.notify()
            pending = self.waiting[index]
        return pending.result()

    def read_at(self, offset: int, length: int) -> bytes:
        if min(offset, length) < 0 or offset + length > self.plan.logical:
            raise ValueError("outside logical image")
        if not length:
            return b""
        index, pos = divmod(offset, BLOCK)
        if length <= BLOCK - pos:
            return self.block(index)[pos:pos + length]
        if _join_blocks:
            # Keep block references alive through eviction. Write each partial range once.
            spans = []
            while length:
                index, pos = divmod(offset, BLOCK)
                n = min(length, BLOCK - pos)
                spans.append((self.block(index), pos, pos+n))
                offset += n
                length -= n
            return _join_blocks(spans)
        pieces = []
        while length:
            index, pos = divmod(offset, BLOCK)
            n = min(length, BLOCK - pos)
            pieces.append(self.block(index)[pos:pos + n])
            offset += n
            length -= n
        return b"".join(pieces)

    def close(self, cancel: Callable[[], None] | None = None) -> None:
        with self.lock:
            self.closed = True
            for index in self.queue.drain():
                self.waiting.pop(index).set_exception(OSError("image cache closed"))
            self.lock.notify_all()
        if cancel is not None:
            cancel()
        for thread in self.threads:
            thread.join()
        self.blocks.clear()
        event("image_ram_end", loaded=self.loaded, hits=self.hits, failed_blocks=self.failures,
              evictions=self.evictions)


@contextmanager
def _report(cache: Blocks, callback: Callable[[int, int, int, int], None]) -> Iterator[None]:
    # Report resident bytes, not cumulative reads. Never block a loader on the GUI pipe.
    stop = Event()
    previous = None

    def snapshot() -> None:
        nonlocal previous
        with cache.lock:
            state = (cache.used, cache.plan.capacity, cache.plan.logical, cache.failures)
        if state != previous:
            callback(*state)
            previous = state

    def monitor() -> None:
        while not stop.wait(0.5):
            snapshot()

    snapshot()
    thread = Thread(target=monitor, daemon=True)
    thread.start()
    try:
        yield
    finally:
        stop.set()
        thread.join()
        snapshot()


@contextmanager
def scan_ram(fs: Any, progress: Callable[[int, int, int, int], None] | None = None, *,
             engine_reserve: int = 0) -> Iterator[None]:
    img = fs._img
    ewf = False
    if type(img) is not RawImage:
        from analizator.isolated import IsolatedImage

        ewf = isinstance(img, IsolatedImage) and img.kind in ("e01", "ex01") and img.sandbox and fs._sandbox
    if not ewf and (type(img) is not RawImage or not stat.S_ISREG(img.stat().st_mode)):
        yield
        return
    info = img.info()
    try:
        available = available_memory()
    except (ImportError, OSError):
        available = 0
    config = plan(info.size, available, os.process_cpu_count() or 1, engine_reserve=engine_reserve)
    mode = "off" if not config.capacity else "full" if config.capacity == info.size else "rolling"
    charge = config.reservation(available, engine_reserve)
    event("image_ram", mode=mode, logical=info.size, available=available, capacity=config.capacity,
          loaders=config.loaders, compact=config.compact, analysis_budget=max(0, available * 4 // 5 - charge))
    if not config.capacity:
        yield
        return
    with ExitStack() as stack:
        stack.enter_context(reserve_image(available, charge))
        decoders = None
        if ewf:
            from analizator.ewf_ram import Decoders

            decoders = Decoders(img, config.loaders)
            stack.callback(decoders.close)
            if not decoders.start():
                event("image_ram_fallback", reason="sandboxed EWF decoder unavailable")
                stack.close()
                yield
                return
            reader = decoders.read
        elif _read_raw is not None:
            origin = identity(img.stat())

            def reader(start: int, length: int) -> bytes:
                return _read_raw(info.path, origin, start, length)
        else:
            origin = identity(img.stat())
            pool = stack.enter_context(ProcessPoolExecutor(config.loaders, mp_context=multiprocessing.get_context("spawn")))

            def reader(start: int, length: int) -> bytes:
                return pool.submit(_raw, info.path, origin, start, length).result()

        cache = Blocks(config, reader, fs._part.offset)
        if decoders:
            cache.logical_retry = decoders.read
        try:
            with ExitStack() as reporting:
                if progress is not None:
                    reporting.enter_context(_report(cache, progress))
                cache.start()
                fs._scan_blocks = cache
                yield
        finally:
            fs._scan_blocks = None
            cache.close(decoders.close if decoders else None)
