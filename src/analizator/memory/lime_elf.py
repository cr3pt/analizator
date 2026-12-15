# FILE: src/analizator/memory/lime_elf.py
"""LiME (Linux Memory Extractor, also AVML v1) and ELF core dumps (QEMU dump-guest-memory,
VirtualBox dumpvmcore, makedumpfile ELF): their memory runs and descriptive notes."""
import struct
from typing import Any

from analizator.memory.layer import MAX_RUNS, DumpFormatError, ReadFn, Run

LIME_HEADER = struct.Struct("<4sIQQ8s")
PT_LOAD, PT_NOTE = 1, 4
MAX_NOTES = 1 << 20
VMCOREINFO_KEYS = ("OSRELEASE", "BUILD-ID", "PAGESIZE", "KERNELOFFSET")


def lime_runs(read: ReadFn, size: int) -> tuple[list[Run], dict[str, Any]]:
    runs: list[Run] = []
    off = 0
    while off + LIME_HEADER.size <= size:
        magic, version, start, end, _ = LIME_HEADER.unpack(read(off, LIME_HEADER.size))
        if magic != b"EMiL":
            raise DumpFormatError(f"LiME: no range header at file offset {off:#x}")
        if version != 1 or end < start:
            raise DumpFormatError(f"LiME: bad range header at {off:#x} (version {version})")
        length = end - start + 1
        if off + LIME_HEADER.size + length > size:
            raise DumpFormatError(f"LiME: range {start:#x}-{end:#x} is cut off by the end of the file")
        runs.append(Run(start, off + LIME_HEADER.size, length))
        if len(runs) > MAX_RUNS:
            raise DumpFormatError("LiME: too many ranges")
        off += LIME_HEADER.size + length
    return runs, {"ranges": len(runs), "trailing_bytes": size - off}


def _elf_layout(hdr: bytes) -> tuple[str, int, int, int]:
    """(struct prefix, phoff, phentsize, phnum) of a little-endian ELF32/ELF64 header."""
    cls, data = hdr[4], hdr[5]
    if data != 1:
        raise DumpFormatError("ELF core: only little-endian dumps are supported")
    if cls == 2:
        phoff, = struct.unpack_from("<Q", hdr, 32)
        phentsize, phnum = struct.unpack_from("<HH", hdr, 54)
        return "64", phoff, phentsize, phnum
    if cls == 1:
        phoff, = struct.unpack_from("<I", hdr, 28)
        phentsize, phnum = struct.unpack_from("<HH", hdr, 42)
        return "32", phoff, phentsize, phnum
    raise DumpFormatError(f"ELF core: unknown class {cls}")


def _phdr(bits: str, raw: bytes) -> tuple[int, int, int, int, int]:
    """(type, offset, vaddr, paddr, filesz)"""
    if bits == "64":
        p_type, _, off, vaddr, paddr, filesz = struct.unpack_from("<IIQQQQ", raw)
    else:
        p_type, off, vaddr, paddr, filesz = struct.unpack_from("<IIIII", raw)
    return p_type, off, vaddr, paddr, filesz


def elf_runs(read: ReadFn, size: int) -> tuple[list[Run], dict[str, Any]]:
    hdr = read(0, 64)
    bits, phoff, phentsize, phnum = _elf_layout(hdr)
    machine, = struct.unpack_from("<H", hdr, 18)
    if phentsize < (56 if bits == "64" else 32) or phnum == 0 or phoff + phentsize * phnum > size:
        raise DumpFormatError("ELF core: bad program header table")
    table = read(phoff, phentsize * phnum)
    loads, notes = [], []
    for i in range(phnum):
        p_type, off, vaddr, paddr, filesz = _phdr(bits, table[i * phentsize:(i + 1) * phentsize])
        if p_type == PT_LOAD and filesz:
            loads.append((off, vaddr, paddr, filesz))
        elif p_type == PT_NOTE and filesz:
            notes.append((off, filesz))
    use_vaddr = len(loads) > 1 and all(p == 0 for _, _, p, _ in loads)  # tools that leave paddr empty
    runs = [Run(v if use_vaddr else p, off, n) for off, v, p, n in loads]
    meta: dict[str, Any] = {"elf_class": bits, "machine": machine, "segments": len(runs),
                            "addresses": "virtual" if use_vaddr else "physical"}
    meta.update(_notes(read, size, notes))
    return runs, meta


def _notes(read: ReadFn, size: int, notes: list[tuple[int, int]]) -> dict[str, Any]:
    """Note names (e.g. CORE, QEMU, VBCORE) and the Linux VMCOREINFO fields worth showing."""
    names: dict[str, int] = {}
    info: dict[str, str] = {}
    for off, length in notes:
        if off + length > size or length > MAX_NOTES:
            continue
        buf, pos = read(off, length), 0
        while pos + 12 <= len(buf):
            namesz, descsz, _ = struct.unpack_from("<III", buf, pos)
            name_end = pos + 12 + namesz
            desc_at = pos + 12 + ((namesz + 3) & ~3)
            if desc_at + descsz > len(buf):
                break
            name = buf[pos + 12:name_end].rstrip(b"\0").decode("ascii", "replace")[:32]
            names[name] = names.get(name, 0) + 1
            if name == "VMCOREINFO":
                info.update(_vmcoreinfo(buf[desc_at:desc_at + descsz]))
            pos = desc_at + ((descsz + 3) & ~3)
    out: dict[str, Any] = {"notes": dict(list(names.items())[:32])}
    if info:
        out["vmcoreinfo"] = info
    return out


def _vmcoreinfo(desc: bytes) -> dict[str, str]:
    out = {}
    for line in desc.decode("ascii", "replace").splitlines():
        key, _, value = line.partition("=")
        if key in VMCOREINFO_KEYS:
            out[key] = value[:128]
    return out
