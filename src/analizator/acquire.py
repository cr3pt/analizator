# FILE: src/analizator/acquire.py
"""RAW acquisition of a file or block device with single-pass hashing (T-013a, NIST SP 800-86).

The source is opened O_RDONLY only (never written, never mounted). Unreadable sectors are
retried one by one, zero-filled and logged; the image is then re-read and its hashes compared.
Output (RAW file or E01 segments) is created exclusively, fsync'ed and made read-only (0400).
"""
import errno
import hashlib
import os
import stat
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import Any

from analizator.hashing import CHUNK, LOGICAL_MEDIA, Digests, hash_image
from analizator.imageio.ewf_writer import DEFAULT_SEGMENT, EwfMeta, EwfWriter
from analizator.private_output import private_opener
from analizator.sector_ranges import MAX_BAD_LOGGED, sector_runs
from analizator.worker.gate import require_worker_sandbox

Reader = Callable[[int, int], bytes]  # (offset, size) -> bytes; raises OSError on media errors
BLKGETSIZE64 = 0x80081272
BLKSSZGET = 0x1268
DKIOCGETBLOCKSIZE = 0x40046418  # macOS <sys/disk.h>: _IOR('d', 24, uint32_t)
DKIOCGETBLOCKCOUNT = 0x40086419  # _IOR('d', 25, uint64_t)


@dataclass(slots=True)
class AcquireResult:
    source: str
    output: str
    size: int
    sector_size: int
    digests: Digests
    bad_sectors: list[int] = field(default_factory=list)
    bad_sector_count: int = 0
    verified: bool | None = None
    source_mounted: bool | None = None
    format: str = "raw"
    files: list[str] = field(default_factory=list)
    started_ns: int = 0
    finished_ns: int = 0

    def read_details(self) -> dict[str, object]:
        return {
            "sector_size": self.sector_size,
            "zero_filled_ranges": sector_runs(self.bad_sectors),
            "read_status": "zero_filled_at_acquisition" if self.bad_sector_count else "full_read_at_acquisition",
            "ranges_complete": len(self.bad_sectors) == self.bad_sector_count,
        }

    def to_json(self) -> dict[str, object]:
        return {**asdict(self), **self.read_details(), "digest_scope": LOGICAL_MEDIA}


def source_geometry(fd: int) -> tuple[int, int, bool]:
    """(size, sector size, is block device). Device ioctls on Linux and macOS."""
    st = os.fstat(fd)
    if not stat.S_ISBLK(st.st_mode) and not stat.S_ISCHR(st.st_mode):
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("source must be a regular file or a block/character device")
        return st.st_size, 512, False
    if sys.platform.startswith("linux"):
        import fcntl
        import struct

        size = struct.unpack("Q", fcntl.ioctl(fd, BLKGETSIZE64, b"\0" * 8))[0]
        sector = struct.unpack("i", fcntl.ioctl(fd, BLKSSZGET, b"\0" * 4))[0]
    elif sys.platform == "darwin":  # lseek(SEEK_END) on /dev/(r)diskN gives 0 on macOS
        import fcntl
        import struct

        sector = struct.unpack("I", fcntl.ioctl(fd, DKIOCGETBLOCKSIZE, b"\0" * 4))[0]
        size = struct.unpack("Q", fcntl.ioctl(fd, DKIOCGETBLOCKCOUNT, b"\0" * 8))[0] * sector
    else:
        size, sector = os.lseek(fd, 0, os.SEEK_END), 512
    if size <= 0 or sector <= 0:
        raise ValueError("cannot determine device size (on macOS use /dev/rdiskN; see docs/ACQUISITION.md)")
    return size, sector, True


def _read_chunk(read: Reader, off: int, n: int, sector: int, res: AcquireResult) -> bytes:
    try:
        data = read(off, n)
        if len(data) == n:
            return data
    except OSError as exc:
        if exc.errno not in (errno.EIO, errno.ENXIO, errno.EINVAL, None):
            raise
    out = bytearray()
    for s in range(off, off + n, sector):
        k = min(sector, off + n - s)
        try:
            piece = read(s, k)
        except OSError as exc:
            if exc.errno not in (errno.EIO, errno.ENXIO, errno.EINVAL, None):
                raise
            piece = b""
        if len(piece) != k:
            res.bad_sector_count += 1
            if len(res.bad_sectors) < MAX_BAD_LOGGED:
                res.bad_sectors.append(s // sector)
            piece = bytes(k)
        out += piece
    return bytes(out)


def copy(read: Reader, size: int, sector: int, out: Any, res: AcquireResult,
         chunk: int = CHUNK, progress: Callable[[int], None] | None = None) -> Digests:
    chunk = max(sector, chunk - chunk % sector)
    md5, sha1, sha256 = hashlib.md5(), hashlib.sha1(), hashlib.sha256()
    off = 0
    while off < size:
        data = _read_chunk(read, off, min(chunk, size - off), sector, res)
        for h in (md5, sha1, sha256):
            h.update(data)
        out.write(data)
        off += len(data)
        if progress:
            progress(off)
    return Digests(size, md5.hexdigest(), sha1.hexdigest(), sha256.hexdigest())


def hash_file(path: str, chunk: int = CHUNK) -> Digests:
    from analizator.hashing import hash_chunks

    with open(path, "rb") as fh:
        return hash_chunks(iter(lambda: fh.read(chunk), b""))


def _sys_block(dev: int) -> str | None:
    """Real sysfs path of a Linux block device number, e.g. /sys/devices/.../block/sda/sda1."""
    p = f"/sys/dev/block/{os.major(dev)}:{os.minor(dev)}"
    return os.path.realpath(p) if os.path.exists(p) else None


def _under(child: str | None, parent: str | None) -> bool:
    return bool(child and parent and (child + "/").startswith(parent.rstrip("/") + "/"))


def output_on_source(source_rdev: int, output: str) -> bool:
    """True when the output directory's filesystem lives on the source device or a partition of it."""
    out_dev = os.stat(os.path.dirname(os.path.abspath(output)) or ".").st_dev
    if out_dev == source_rdev:
        return True
    return _under(_sys_block(out_dev), _sys_block(source_rdev))


def mounted(source_rdev: int, mountinfo: str = "/proc/self/mountinfo") -> bool | None:
    """Linux: is the device or one of its partitions mounted? None when unknown (other OSes)."""
    if not os.path.exists(mountinfo):
        return None
    src = _sys_block(source_rdev)
    with open(mountinfo, encoding="utf-8", errors="replace") as fh:
        for line in fh:
            major, _, minor = line.split()[2].partition(":")
            dev = os.makedev(int(major), int(minor))
            if dev == source_rdev or (src and _under(_sys_block(dev), src)):
                return True
    return False


def _retain_incomplete(path: str) -> None:
    """Reserve a marker without overwriting a previous interrupted attempt."""
    for attempt in range(10_000):
        suffix = f".{attempt}" if attempt else ""
        partial = path + suffix + ".incomplete"
        try:
            with open(partial, "xb", opener=private_opener):
                pass
        except FileExistsError:
            continue
        os.replace(path, partial)
        return
    raise FileExistsError("too many incomplete acquisition copies; choose a different output name")


def _write_raw(output: str, run: Callable[[Any], Digests]) -> tuple[Digests, list[str]]:
    with open(output, "xb", opener=private_opener) as out:
        try:
            d = run(out)
            out.flush()
            os.fsync(out.fileno())
        except BaseException:
            out.close()
            _retain_incomplete(output)
            raise
    return d, [output]


def _write_e01(output: str, res: AcquireResult, meta: EwfMeta | None, segment_size: int, physical: bool,
               run: Callable[[Any], Digests]) -> tuple[Digests, list[str]]:
    if res.size % res.sector_size:
        raise ValueError(f"E01 needs a size that is a multiple of {res.sector_size} bytes; use RAW")
    w = EwfWriter(output, res.size, res.sector_size, meta, segment_size, physical)
    try:
        d = run(w)
        return d, w.finish(d.md5, d.sha1, res.bad_sectors)
    except BaseException:
        if w.fh is not None:
            w.fh.close()
        for name in w.segments:
            _retain_incomplete(name)
        raise


def _verify(fmt: str, files: list[str], expected: Digests) -> bool | None:
    if fmt == "raw":
        return hash_file(files[0]) == expected
    try:
        from analizator.imageio.ewf import EwfImage

        with EwfImage(files[0]) as img:
            return hash_image(img) == expected and img.stored_hashes().get("md5") == expected.md5
    except RuntimeError:  # pyewf not installed: cannot verify here
        return None


def acquire(source: str, output: str, *, fmt: str = "raw", meta: EwfMeta | None = None,
            segment_size: int = DEFAULT_SEGMENT, chunk: int = CHUNK, verify: bool = True,
            progress: Callable[[int], None] | None = None) -> AcquireResult:
    require_worker_sandbox()
    if fmt not in ("raw", "e01"):
        raise ValueError("format must be raw or e01")
    fd = os.open(source, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        size, sector, is_dev = source_geometry(fd)
        rdev = os.fstat(fd).st_rdev
        if is_dev and sys.platform == "darwin":
            from analizator.acquire_macos import check_device

            check_device(source, size, sector)
            source_mounted: bool | None = False
        else:
            source_mounted = mounted(rdev) if is_dev else None
        if is_dev and output_on_source(rdev, output):
            raise ValueError("refusing to write the image onto the source device")
        res = AcquireResult(source, output, size, sector, Digests(0, "", "", ""), started_ns=time.time_ns(),
                            source_mounted=source_mounted, format=fmt)

        def run(sink: Any) -> Digests:
            return copy(lambda off, n: os.pread(fd, n, off), size, sector, sink, res, chunk, progress)

        res.digests, res.files = (_write_raw(output, run) if fmt == "raw"
                                  else _write_e01(output, res, meta, segment_size, is_dev, run))
    finally:
        os.close(fd)
    for name in res.files:
        os.chmod(name, 0o400)
    res.finished_ns = time.time_ns()
    if verify:
        res.verified = _verify(fmt, res.files, res.digests)
    return res
