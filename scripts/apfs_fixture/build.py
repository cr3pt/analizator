# FILE: scripts/apfs_fixture/build.py
"""Cut a small APFS test fixture out of the synthetic macOS image (scripts/macos_image).

Keeps every block that is a valid APFS object (superblocks, checkpoints, object maps, B-trees)
and the data of files up to MAX_FILE bytes, live and in every snapshot; all other blocks are
dropped (read back as zeros). Output: gzip of "APFSFIX1", block size, block count, n, then n x
(u32 block number, block). Usage: build.py IMAGE.raw PARTITION_OFFSET OUT.gz
"""
import gzip
import struct
import sys

from analizator.fs.apfs_obj import checksum_ok
from analizator.fs.apfs_snap import ApfsContainer
from analizator.fs.apfs_tree import FsTree

MAX_FILE = 64 * 1024


class Src:
    def __init__(self, path: str) -> None:
        self.f = open(path, "rb")

    def read_at(self, off: int, n: int) -> bytes:
        self.f.seek(off)
        return self.f.read(n)


def data_blocks(tree: FsTree, bs: int) -> set[int]:
    keep: set[int] = set()
    stack, seen = [2], set()
    while stack:
        rec = tree.records(stack.pop())
        for d in rec.drecs:
            if d.file_id in seen:
                continue
            seen.add(d.file_id)
            kid = tree.records(d.file_id)
            if kid.inode is None:
                continue
            if kid.inode.mode & 0o170000 == 0o040000:
                stack.append(d.file_id)
            elif kid.inode.size <= MAX_FILE:
                for _, length, phys in tree.extents(kid.inode.private_id):
                    if phys:
                        keep.update(range(phys, phys + (length + bs - 1) // bs))
    return keep


def main(image: str, offset: int, out: str) -> None:
    src = Src(image)
    c = ApfsContainer(src, offset, 1 << 40)
    bs, count = c.nx.block_size, c.nx.block_count
    c = ApfsContainer(src, offset, bs * count)
    keep: set[int] = set()
    for v in c.volumes():
        trees = [(v.root_tree_oid, v.xid)]
        trees += [(c.snapshot_sb(v, s).root_tree_oid, s.xid) for s in c.snapshots(v)]
        for root, xid in trees:
            keep |= data_blocks(FsTree(c.blk, v.omap_paddr, root, xid, v.hashed_names), bs)
    for i in range(count):
        b = src.read_at(offset + i * bs, bs)
        if b.strip(b"\0") and checksum_ok(b):
            keep.add(i)
    with gzip.open(out, "wb", compresslevel=9) as f:
        f.write(b"APFSFIX1" + struct.pack("<IQI", bs, count, len(keep)))
        for i in sorted(keep):
            f.write(struct.pack("<I", i) + src.read_at(offset + i * bs, bs))
    print(f"{len(keep)} of {count} blocks kept")


if __name__ == "__main__":
    main(sys.argv[1], int(sys.argv[2]), sys.argv[3])
