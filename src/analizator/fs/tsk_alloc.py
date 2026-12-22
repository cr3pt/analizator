# FILE: src/analizator/fs/tsk_alloc.py
"""Unallocated byte ranges of a pytsk3 filesystem (T-033b).

pytsk3 has no block walk, so "allocated" = blocks in the non-resident data runs of every
allocated file and directory (including TSK's virtual files such as $FAT1, $MBR or NTFS $Bitmap).
Filesystem metadata that no file covers (e.g. ext4 inode tables) counts as unallocated: carving
there can only add false positives, never miss data held in a file.
"""
from typing import Any

MAX_RUNS = 5_000_000
_SPARSE_OR_FILLER = 0x1 | 0x2  # TSK_FS_ATTR_RUN_FLAG_FILLER | TSK_FS_ATTR_RUN_FLAG_SPARSE


def _runs(f: Any) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for attr in f:
        for run in attr:
            if int(run.flags) & _SPARSE_OR_FILLER or int(run.len) <= 0:
                continue
            out.append((int(run.addr), int(run.addr) + int(run.len)))
    return out


def merge(intervals: list[tuple[int, int]]) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    for a, b in sorted(intervals):
        if out and a <= out[-1][1]:
            out[-1] = (out[-1][0], max(out[-1][1], b))
        else:
            out.append((a, b))
    return out


def complement(used: list[tuple[int, int]], total: int) -> list[tuple[int, int]]:
    free, pos = [], 0
    for a, b in merge(used):
        if a > pos:
            free.append((pos, min(a, total)))
        pos = max(pos, b)
    if pos < total:
        free.append((pos, total))
    return [(a, b) for a, b in free if b > a]


def unallocated_ranges(fs: Any) -> list[tuple[int, int]]:
    """Byte ranges (start, end) relative to the start of the filesystem."""
    info = fs._fs.info
    bs, count = int(info.block_size), int(info.block_count)
    used: list[tuple[int, int]] = []
    seen: set[int] = set()
    for e in fs.walk():
        if not e.allocated or e.inode in seen or e.kind not in ("file", "dir", "symlink", "other"):
            continue
        seen.add(e.inode)
        try:
            used += _runs(fs._fs.open_meta(inode=e.inode))
        except OSError as exc:
            fs.errors.append(f"cannot read runs of {e.path}: {exc}")
        if len(used) > MAX_RUNS:
            used = merge(used)
            if len(used) > MAX_RUNS:
                raise ValueError("too many data runs to compute unallocated space")
    return [(a * bs, b * bs) for a, b in complement(used, count)]


def _check_free(bitmap: Any, start: int, end: int) -> None:
    """Check [start, end) in NTFS $Bitmap, least significant bit first."""
    pos, stop = start // 8, (end + 7) // 8
    while pos < stop:
        count = min(stop - pos, 64 * 1024)
        data = bytearray(bitmap.read_random(pos, count))
        if len(data) != count:
            raise ValueError("short NTFS $Bitmap read")
        if pos == start // 8:
            data[0] &= (0xFF << (start % 8)) & 0xFF
        if pos + count == stop and end % 8:
            data[-1] &= (1 << (end % 8)) - 1
        if data != bytes(count):
            raise ValueError(f"NTFS $Bitmap reports allocated clusters in [{start}, {end})")
        pos += count


def check_deleted_ntfs(fs: Any, inode: int, size: int) -> None:
    """Validate the unnamed $DATA stream before recovery sends any file content."""
    tsk = fs._tsk
    file = fs._fs.open_meta(inode=inode)
    stream = None
    for attr in file:
        if attr.info.type == tsk.TSK_FS_ATTR_TYPE_NTFS_DATA and not attr.info.name:
            if stream is not None:
                raise ValueError("ambiguous NTFS $DATA")
            stream = attr
    if stream is None or int(stream.info.size) != size:
        raise ValueError("missing or inconsistent NTFS $DATA")
    storage = int(stream.info.flags) & (int(tsk.TSK_FS_ATTR_RES) | int(tsk.TSK_FS_ATTR_NONRES))
    if storage == int(tsk.TSK_FS_ATTR_RES):
        return
    bs, total = int(fs._fs.info.block_size), int(fs._fs.info.block_count)
    if storage != int(tsk.TSK_FS_ATTR_NONRES) or bs <= 0 or total <= 0:
        raise ValueError("invalid NTFS stream or cluster geometry")
    needed = (size + bs - 1) // bs
    bitmap = fs._fs.open_meta(inode=6)  # NTFS volume $Bitmap, not $MFT::$BITMAP
    covered = 0
    for i, run in enumerate(stream):
        if i >= MAX_RUNS or int(run.offset) != covered or int(run.len) <= 0:
            raise ValueError("invalid NTFS data run")
        length = min(int(run.len), needed - covered)
        flags = int(run.flags)
        if flags == 0:
            start = int(run.addr)
            if start < 0 or start + length > total:
                raise ValueError("NTFS data run outside volume")
            _check_free(bitmap, start, start + length)
        elif flags != 0x2:  # only explicit sparse runs need no physical clusters
            raise ValueError("unverifiable NTFS data run")
        covered += length
        if covered == needed:
            return
    raise ValueError("incomplete NTFS data runs")
