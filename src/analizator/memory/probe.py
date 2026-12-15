# FILE: src/analizator/memory/probe.py
"""Is an evidence file a memory dump rather than a disk image? (T-059h)

Used when evidence is opened, before anything is hashed into the case as a disk image. Only the first
PROBE_BYTES are read (plain reads, nothing parsed beyond magic numbers), as sniff() does for containers.
A dump with a memory header (LiME, ELF core, crash dump, minidump, AVML, hiberfil, VMware state) is a dump
whatever its name. A headerless file is a raw dump only when its extension says so (.mem, .vmem, .raw...)
and no partition table or file system starts in it.
"""
import os
import stat
from pathlib import Path

from analizator.memory.formats import detect

PROBE_BYTES = 0x10100  # btrfs superblock magic at 0x10040
MEMORY_HEADERS = frozenset({"lime", "elfcore", "crashdump64", "crashdump32", "minidump", "avml", "hiberfil",
                            "vmware-state"})
MEMORY_EXTENSIONS = frozenset({".mem", ".vmem", ".raw", ".lime", ".dmp", ".core", ".mddramimage"})
# (offset, magic, name): the start of a partition table or file system
_DISK = (
    (512, b"EFI PART", "GPT"), (4096, b"EFI PART", "GPT (4 KiB sectors)"), (0, b"ER", None),
    (32, b"NXSB", "APFS"), (1024, b"H+\x00\x04", "HFS+"), (1024, b"HX\x00\x05", "HFSX"),
    (1080, b"\x53\xef", "ext2/3/4"), (3, b"NTFS    ", "NTFS"), (3, b"EXFAT   ", "exFAT"),
    (3, b"-FVE-FS-", "BitLocker"), (54, b"FAT1", "FAT"), (82, b"FAT32   ", "FAT32"), (0, b"XFSB", "XFS"),
    (0x10040, b"_BHRfS_M", "btrfs"), (512, b"LABELONE", "LVM"), (0, b"LUKS\xba\xbe", "LUKS"),
    (0x8001, b"CD001", "ISO 9660"), (510, b"\x55\xaa", "MBR or boot sector"),
)


def disk_layout(head: bytes) -> str | None:
    """Name of the partition table or file system starting in head, or None."""
    if head[:2] == b"ER" and head[512:514] == b"PM":
        return "Apple Partition Map"
    for off, magic, name in _DISK:
        if name and head[off:off + len(magic)] == magic:
            return name
    return None


def read_head(path: str) -> bytes:
    with open(path, "rb") as fh:
        return fh.read(PROBE_BYTES)


def memory_kind(path: str) -> str | None:
    """Memory dump format (memory/formats.py kind) of path, or None when it is not (or may not be) a dump.

    Devices, directories and empty files are never dumps. OSError propagates."""
    st = os.stat(path)
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
        return None
    head = read_head(path)
    kind = detect(head)
    if kind in MEMORY_HEADERS:
        return kind
    if kind != "raw" or disk_layout(head):
        return None
    return "raw" if Path(path).suffix.lower() in MEMORY_EXTENSIONS else None


def maybe_memory(path: str) -> bool:
    """True for a headerless file with no partition table or file system at its start, whatever its
    name: offered as a memory dump once opening it as a disk image has failed."""
    try:
        if memory_kind(path):
            return True
        if not stat.S_ISREG(os.stat(path).st_mode):
            return False
        head = read_head(path)
    except OSError:
        return False
    return detect(head) == "raw" and disk_layout(head) is None
