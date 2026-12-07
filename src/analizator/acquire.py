# FILE: src/analizator/acquire.py
"""RAW acquisition of a file or block device with single-pass hashing (T-013a, NIST SP 800-86).

The source is opened O_RDONLY only (never written, never mounted). Unreadable sectors are
retried one by one, zero-filled and logged; the image is then re-read and its hashes compared.
The output is created exclusively (never overwritten), fsync'ed and made read-only (0444).
"""
import errno
import hashlib
import os
import stat
import sys
import time
from collections.abc import Callable
from dataclasses import asdict, dataclass, field
from typing import BinaryIO

from analizator.hashing import CHUNK, Digests

Reader = Callable[[int, int], bytes]  # (offset, size) -> bytes; raises OSError on media errors
MAX_BAD_LOGGED = 10_000
BLKGETSIZE64 = 0x80081272
BLKSSZGET = 0x1268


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
    started_ns: int = 0
    finished_ns: int = 0

    def to_json(self) -> dict[str, object]:
        return asdict(self)


def source_geometry(fd: int) -> tuple[int, int, bool]:
    """(size, sector size, is block device). Linux ioctls for devices; lseek otherwise."""
    st = os.fstat(fd)
    if not stat.S_ISBLK(st.st_mode) and not stat.S_ISCHR(st.st_mode):
        if not stat.S_ISREG(st.st_mode):
            raise ValueError("source must be a regular file or a block/character device")
        return st.st_size, 512, False
    size, sector = os.lseek(fd, 0, os.SEEK_END), 512
    if sys.platform.startswith("linux"):
        import fcntl
        import struct

        size = struct.unpack("Q", fcntl.ioctl(fd, BLKGETSIZE64, b"\0" * 8))[0]
        sector = struct.unpack("i", fcntl.ioctl(fd, BLKSSZGET, b"\0" * 4))[0]
    if size <= 0:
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


def copy(read: Reader, size: int, sector: int, out: BinaryIO, res: AcquireResult,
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


def acquire(source: str, output: str, *, chunk: int = CHUNK, verify: bool = True,
            progress: Callable[[int], None] | None = None) -> AcquireResult:
    fd = os.open(source, os.O_RDONLY | getattr(os, "O_BINARY", 0))
    try:
        size, sector, is_dev = source_geometry(fd)
        rdev = os.fstat(fd).st_rdev
        if is_dev and output_on_source(rdev, output):
            raise ValueError("refusing to write the image onto the source device")
        res = AcquireResult(source, output, size, sector, Digests(0, "", "", ""), started_ns=time.time_ns(),
                            source_mounted=mounted(rdev) if is_dev else None)
        with open(output, "xb") as out:
            try:
                res.digests = copy(lambda off, n: os.pread(fd, n, off), size, sector, out, res, chunk, progress)
                out.flush()
                os.fsync(out.fileno())
            except BaseException:
                out.close()
                os.replace(output, output + ".incomplete")
                raise
    finally:
        os.close(fd)
    os.chmod(output, 0o444)
    res.finished_ns = time.time_ns()
    if verify:
        res.verified = hash_file(output) == res.digests
    return res
