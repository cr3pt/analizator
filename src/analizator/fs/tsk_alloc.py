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
