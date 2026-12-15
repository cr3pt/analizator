"""Builders of small memory dumps for tests (T-059): LiME, ELF core, Windows crash dumps (64/32-bit)."""
import struct

PAGE = 4096


def lime(ranges: list[tuple[int, bytes]]) -> bytes:
    out = b""
    for start, data in ranges:
        out += struct.pack("<4sIQQ8s", b"EMiL", 1, start, start + len(data) - 1, b"\0" * 8) + data
    return out


def elf_core(segments: list[tuple[int, bytes]], vmcoreinfo: str | None = None, paddr: bool = True) -> bytes:
    """ELF64 core: one PT_NOTE (VMCOREINFO when given) and a PT_LOAD per segment."""
    notes = b""
    if vmcoreinfo is not None:
        name, desc = b"VMCOREINFO\0", vmcoreinfo.encode()
        notes = struct.pack("<III", len(name), len(desc), 0) + name.ljust((len(name) + 3) & ~3, b"\0") \
            + desc.ljust((len(desc) + 3) & ~3, b"\0")
    phnum = len(segments) + 1
    off = 64 + 56 * phnum
    phdrs = struct.pack("<IIQQQQQQ", 4, 0, off, 0, 0, len(notes), len(notes), 0)
    off += len(notes)
    body = notes
    for addr, data in segments:
        phdrs += struct.pack("<IIQQQQQQ", 1, 7, off, addr, addr if paddr else 0, len(data), len(data), PAGE)
        body += data
        off += len(data)
    ehdr = b"\x7fELF" + bytes([2, 1, 1]) + b"\0" * 9 + struct.pack(
        "<HHIQQQIHHHHHH", 4, 62, 1, 0, 64, 0, 0, 64, 56, phnum, 0, 0, 0)
    return ehdr + phdrs + body


def _hdr64(dump_type: int, filetime: int = 0) -> bytearray:
    h = bytearray(b"PAGE" * (0x2000 // 4))  # unused fields hold "PAGE" like real dumps
    h[0:8] = b"PAGEDU64"
    struct.pack_into("<IIQ", h, 8, 15, 19045, 0x1AD000)
    struct.pack_into("<III", h, 0x30, 0x8664, 4, 0xE2)
    struct.pack_into("<4Q", h, 0x40, 1, 2, 3, 4)
    struct.pack_into("<Q", h, 0x80, 0xFFFFF80000000000)
    struct.pack_into("<I", h, 0xF98, dump_type)
    struct.pack_into("<Q", h, 0xFA8, filetime)
    return h


def crash64_full(runs: list[tuple[int, bytes]], filetime: int = 0) -> bytes:
    """runs: (base page, data of whole pages)."""
    h = _hdr64(1, filetime)
    struct.pack_into("<IIQ", h, 0x88, len(runs), 0, sum(len(d) // PAGE for _, d in runs))
    for i, (base, data) in enumerate(runs):
        struct.pack_into("<QQ", h, 0x98 + 16 * i, base, len(data) // PAGE)
    return bytes(h) + b"".join(d for _, d in runs)


def crash64_bitmap(pages: dict[int, bytes], total_pages: int, dump_type: int = 5) -> bytes:
    h = _hdr64(dump_type)
    bitmap = bytearray((total_pages + 7) // 8)
    for p in pages:
        bitmap[p // 8] |= 1 << (p % 8)
    first = (0x2038 + len(bitmap) + PAGE - 1) // PAGE * PAGE
    sh = b"SDMP" + b"DUMP" + b"\0" * 0x18 + struct.pack("<QQQ", first, len(pages), total_pages)
    head = bytes(h) + sh + bytes(bitmap)
    return head.ljust(first, b"\0") + b"".join(pages[p] for p in sorted(pages))


def crash32_full(runs: list[tuple[int, bytes]]) -> bytes:
    h = bytearray(b"PAGE" * (0x1000 // 4))
    h[0:8] = b"PAGEDUMP"
    struct.pack_into("<IIII", h, 8, 15, 2600, 0x39000, 0)
    struct.pack_into("<III", h, 0x20, 0x14C, 1, 0)
    struct.pack_into("<I", h, 0xF88, 1)
    struct.pack_into("<II", h, 0x64, len(runs), sum(len(d) // PAGE for _, d in runs))
    for i, (base, data) in enumerate(runs):
        struct.pack_into("<II", h, 0x6C + 8 * i, base, len(data) // PAGE)
    return bytes(h) + b"".join(d for _, d in runs)


def page(fill: bytes, marker: bytes = b"", at: int = 100) -> bytes:
    p = bytearray(fill * (PAGE // len(fill)))
    p[at:at + len(marker)] = marker
    return bytes(p)


def minidump(modules: list[str], ranges: list[tuple[int, bytes]], pid: int = 672, stamp: int = 1734260000,
             created: int = 1734250000) -> bytes:
    """MDMP with SystemInfo, MiscInfo, ModuleList, ThreadList and Memory64List."""
    streams: list[tuple[int, bytes]] = []
    streams.append((7, struct.pack("<HHHBBIII", 9, 6, 0, 8, 1, 10, 0, 19045, ) + b"\0" * 36))
    streams.append((15, struct.pack("<IIIIII", 24, 3, pid, created, 0, 0)))
    streams.append((3, struct.pack("<I", 0)))
    n = len(streams) + 2
    dir_rva = 32
    data_rva = dir_rva + 12 * n
    blobs, directory = b"", b""
    for stype, blob in streams:
        directory += struct.pack("<III", stype, len(blob), data_rva + len(blobs))
        blobs += blob
    # module list with names placed after it
    names_rva = data_rva + len(blobs) + 4 + 108 * len(modules)
    mod_blob, name_blob = struct.pack("<I", len(modules)), b""
    for i, name in enumerate(modules):
        enc = name.encode("utf-16-le")
        mod_blob += struct.pack("<QIIII", 0x7FF800000000 + i * 0x100000, 0x80000 + i, 0, 0x5E000000 + i,
                                names_rva + len(name_blob)) + b"\0" * (108 - 24)
        name_blob += struct.pack("<I", len(enc)) + enc + b"\0\0"
    directory += struct.pack("<III", 4, len(mod_blob), data_rva + len(blobs))
    blobs += mod_blob + name_blob
    mem_rva = data_rva + len(blobs) + 16 + 16 * len(ranges)
    mem = struct.pack("<QQ", len(ranges), mem_rva) + b"".join(struct.pack("<QQ", a, len(d)) for a, d in ranges)
    directory += struct.pack("<III", 9, len(mem), data_rva + len(blobs))
    blobs += mem + b"".join(d for _, d in ranges)
    header = b"MDMP" + struct.pack("<IIIIIQ", 0xA793, n, dir_rva, 0, stamp, 0x2)
    return header + directory + blobs
