# FILE: src/analizator/memory/layer.py
"""Physical address layer of a memory dump: sorted runs (physical address -> dump file offset)."""
import bisect
from collections.abc import Callable, Iterator
from dataclasses import dataclass

ReadFn = Callable[[int, int], bytes]
MAX_RUNS = 1 << 20


class DumpFormatError(ValueError):
    """The dump is malformed (or hostile); message is shown to the examiner."""


@dataclass(frozen=True, slots=True)
class Run:
    phys: int
    file_offset: int
    length: int


class PhysicalLayer:
    """Reads physical memory; addresses not covered by any run read as zeros."""

    def __init__(self, read: ReadFn, runs: list[Run], file_size: int) -> None:
        runs = sorted((r for r in runs if r.length > 0), key=lambda r: r.phys)
        if len(runs) > MAX_RUNS:
            raise DumpFormatError(f"too many memory runs ({len(runs)})")
        for prev, cur in zip(runs, runs[1:], strict=False):
            if cur.phys < prev.phys + prev.length:
                raise DumpFormatError(f"overlapping memory runs at {cur.phys:#x}")
        for r in runs:
            if r.phys < 0 or r.file_offset < 0 or r.file_offset + r.length > file_size:
                raise DumpFormatError(f"memory run {r.phys:#x}+{r.length:#x} lies outside the dump file")
        self._read, self.runs = read, runs
        self._starts = [r.phys for r in runs]

    @property
    def max_address(self) -> int:
        return self.runs[-1].phys + self.runs[-1].length if self.runs else 0

    @property
    def mapped(self) -> int:
        return sum(r.length for r in self.runs)

    def file_offset(self, phys: int) -> int | None:
        i = bisect.bisect_right(self._starts, phys) - 1
        if i >= 0 and phys < self.runs[i].phys + self.runs[i].length:
            return self.runs[i].file_offset + phys - self.runs[i].phys
        return None

    def read(self, phys: int, size: int) -> bytes:
        out = bytearray(size)
        i = max(bisect.bisect_right(self._starts, phys) - 1, 0)
        end = phys + size
        for r in self.runs[i:]:
            if r.phys >= end:
                break
            lo, hi = max(phys, r.phys), min(end, r.phys + r.length)
            if lo < hi:
                out[lo - phys:hi - phys] = self._read(r.file_offset + lo - r.phys, hi - lo)
        return bytes(out)

    def chunks(self, size: int, overlap: int, skip: int = 0) -> Iterator[tuple[int, bytes, bool]]:
        """(physical address, bytes, last_in_run) over mapped runs only; consecutive chunks of a run
        overlap by `overlap` bytes so matches across a chunk edge are seen whole."""
        for phys, offset, n, last in self.ranges(size, overlap, skip):
            yield phys, self._read(offset, n), last

    def ranges(self, size: int, overlap: int, skip: int = 0) -> Iterator[tuple[int, int, int, bool]]:
        """Plan chunks without reading unassigned data in a parallel scan."""
        if not 0 <= overlap < size:
            raise ValueError("overlap must be smaller than the chunk")
        if not 0 <= skip <= self.mapped:
            raise ValueError("invalid mapped byte offset")
        for r in self.runs:
            if skip >= r.length:
                skip -= r.length
                continue
            off, skip = skip, 0
            if off % (size - overlap) or (off and off + overlap >= r.length):
                raise ValueError("resume offset is not a chunk boundary")
            while off < r.length:
                n = min(size, r.length - off)
                yield r.phys + off, r.file_offset + off, n, off + n >= r.length
                if off + n >= r.length:
                    break
                off += n - overlap
