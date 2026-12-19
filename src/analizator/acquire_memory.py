# FILE: src/analizator/acquire_memory.py
"""Live RAM capture of the examiner-controlled host (T-072): Linux /proc/kcore -> LiME, no kernel
module (the approach of AVML). Only reads: /proc/iomem gives the "System RAM" ranges, the PT_LOAD
segments of /proc/kcore map them (p_paddr = physical address). Each range becomes one LiME record
(magic EMiL, version 1, first and last physical address). Unreadable pages are written as zeros and
counted. macOS (Apple Silicon: no physical memory access) and Windows (needs a signed kernel driver)
are refused with the reason. The output is new (O_EXCL), fsynced, 0400, hashed while writing."""
import hashlib
import os
import struct
import sys
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime

DISK_FIRST = (
    "Najpierw wykonaj i zweryfikuj obrazy wszystkich dysków objętych sprawą, potem zrzut RAM. "
    "Nie wyłączaj ani nie restartuj hosta przed zrzutem. Jeśli obrazowanie wymaga wyłączenia "
    "lub grozi utratą danych ulotnych, udokumentuj odstępstwo i zabezpiecz RAM wcześniej."
)
LIME_MAGIC = 0x4C694D45
PAGE = 4096
CHUNK = 4 << 20
PT_LOAD = 1


class MemoryAcquireError(OSError):
    pass


@dataclass
class MemoryResult:
    output: str
    ranges: list[tuple[int, int]] = field(default_factory=list)  # (start, end inclusive)
    size: int = 0
    unreadable_pages: int = 0
    unreadable_ranges: list[tuple[int, int]] = field(default_factory=list)
    verified: bool = False
    read_finished_utc: str = ""
    md5: str = ""
    sha1: str = ""
    sha256: str = ""


def unsupported_reason(platform: str = sys.platform) -> str | None:
    if platform.startswith("linux"):
        return None
    if platform == "darwin":
        return ("macOS: physical memory cannot be read on Apple Silicon (and on Intel Macs only with a "
                "third-party kernel extension that SIP blocks); collect live data with `collect` instead")
    if platform == "win32":
        return ("Windows: use evidence ram with a lab-approved WinPmem driver; this tool ships none. "
                "Capture with such a tool, then analyse the dump with `memory`")
    return f"{platform}: live RAM capture is not supported"


def system_ram(iomem: str) -> list[tuple[int, int]]:
    """Top-level "System RAM" ranges of /proc/iomem (start, end inclusive)."""
    out: list[tuple[int, int]] = []
    for line in iomem.splitlines():
        if line.startswith(" ") or ":" not in line:
            continue
        span, _, name = line.partition(" : ")
        if name.strip() != "System RAM":
            continue
        a, _, b = span.partition("-")
        start, end = int(a, 16), int(b, 16)
        if start == end == 0:
            raise MemoryAcquireError("/proc/iomem shows zero addresses: run as root")
        if end < start or (out and start <= out[-1][1]):
            raise MemoryAcquireError("invalid or overlapping System RAM ranges")
        out.append((start, end))
    return out


def kcore_loads(head: bytes) -> list[tuple[int, int, int]]:
    """(p_paddr, p_offset, p_filesz) of the PT_LOAD segments of an ELF64 little-endian kcore header."""
    if len(head) < 64 or head[:4] != b"\x7fELF" or head[4] != 2 or head[5] != 1:
        raise MemoryAcquireError("/proc/kcore is not ELF64 little-endian")
    phoff, = struct.unpack_from("<Q", head, 32)
    phentsize, phnum = struct.unpack_from("<HH", head, 54)
    if phentsize < 56 or phoff + phnum * phentsize > len(head):
        raise MemoryAcquireError("/proc/kcore program headers do not fit the header read")
    loads = []
    for i in range(phnum):
        p_type, _flags, p_offset, _vaddr, p_paddr, p_filesz = struct.unpack_from("<IIQQQQ", head, phoff + i * phentsize)
        if p_type == PT_LOAD and p_paddr != 2**64 - 1 and p_filesz:
            loads.append((p_paddr, p_offset, p_filesz))
    return loads


def _locate(loads: list[tuple[int, int, int]], phys: int) -> tuple[int, int] | None:
    """(file offset, bytes until the segment ends) of physical address phys."""
    for paddr, off, size in loads:
        if paddr <= phys < paddr + size:
            return off + phys - paddr, paddr + size - phys
    return None


def capture(output: str, kcore: str = "/proc/kcore", iomem: str = "/proc/iomem",
            progress: Callable[[int], None] | None = None) -> MemoryResult:
    reason = unsupported_reason() if kcore == "/proc/kcore" else None
    if reason:
        raise MemoryAcquireError(reason)
    if not os.path.exists(kcore):
        raise MemoryAcquireError(f"{kcore} does not exist (container, or kernel without CONFIG_PROC_KCORE)")
    with open(iomem, encoding="ascii", errors="replace") as fh:
        ranges = system_ram(fh.read())
    if not ranges:
        raise MemoryAcquireError("no System RAM ranges in /proc/iomem")
    res = MemoryResult(output, ranges)
    hs = [hashlib.md5(), hashlib.sha1(), hashlib.sha256()]
    fd_in = os.open(kcore, os.O_RDONLY)
    try:
        fd_out = os.open(output, os.O_RDWR | os.O_CREAT | os.O_EXCL, 0o600)
    except BaseException:
        os.close(fd_in)
        raise
    try:
        loads = kcore_loads(os.pread(fd_in, 1 << 20, 0))
        if not loads:
            raise MemoryAcquireError("/proc/kcore gives no physical addresses (kernel too old?)")

        def write(b: bytes) -> None:
            if os.write(fd_out, b) != len(b):
                raise MemoryAcquireError("short RAM dump write")
            for h in hs:
                h.update(b)
            res.size += len(b)

        for start, end in ranges:
            write(struct.pack("<IIQQQ", LIME_MAGIC, 1, start, end, 0))
            phys = start
            while phys <= end:
                n = min(CHUNK, end + 1 - phys)
                loc = _locate(loads, phys)
                data = b""
                if loc is None:
                    n = min([n] + [base - phys for base, _, _ in loads if base > phys])
                else:
                    n = min(n, loc[1])
                    try:
                        data = os.pread(fd_in, n, loc[0])
                    except OSError:
                        data = b""
                if len(data) != n:  # outside kcore or unreadable: zeros, page by page accounting
                    if loc is not None and n > PAGE:
                        n = min(PAGE - phys % PAGE, n)
                        try:
                            data = os.pread(fd_in, n, loc[0])
                        except OSError:
                            data = b""
                if len(data) != n:
                    missing = phys + len(data)
                    if res.unreadable_ranges and res.unreadable_ranges[-1][1] == missing - 1:
                        missing = res.unreadable_ranges.pop()[0]
                    res.unreadable_ranges.append((missing, phys + n - 1))
                    res.unreadable_pages += -(-(n - len(data)) // PAGE)
                    data = data + bytes(n - len(data))
                write(data)
                phys += n
                if progress:
                    progress(res.size)
        res.read_finished_utc = datetime.now(UTC).isoformat()
        os.fsync(fd_out)
        with os.fdopen(os.dup(fd_out), "rb") as check:
            check.seek(0)
            if os.fstat(fd_out).st_size != res.size or hashlib.file_digest(check, "sha256").digest() != hs[2].digest():
                raise MemoryAcquireError("RAM dump SHA-256 mismatch")
        res.verified = True
    except BaseException:
        os.close(fd_out)
        # Never replace a previous partial exhibit.
        os.link(output, output + ".incomplete")
        os.unlink(output)
        raise
    else:
        os.close(fd_out)
    finally:
        os.close(fd_in)
    os.chmod(output, 0o400)
    res.md5, res.sha1, res.sha256 = (h.hexdigest() for h in hs)
    return res
