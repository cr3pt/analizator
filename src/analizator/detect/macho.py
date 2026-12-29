# FILE: src/analizator/detect/macho.py
"""Pure-Python Mach-O / fat (universal) header parser (T-017d2).

Only bytes are parsed: nothing is loaded, executed or passed to codesign/otool. Every offset and
count comes from hostile input and is bounded before use; malformed files raise MachOError.
"""
import struct
from collections.abc import Callable
from dataclasses import dataclass, field

Reader = Callable[[int, int], bytes]  # (offset, size) -> bytes, may return fewer bytes at EOF

MAX_CMDS_SIZE = 4 << 20
MAX_NCMDS = 4096
MAX_STR = 1024
THIN_MAGICS = {b"\xfe\xed\xfa\xce": (">", 28), b"\xce\xfa\xed\xfe": ("<", 28),
               b"\xfe\xed\xfa\xcf": (">", 32), b"\xcf\xfa\xed\xfe": ("<", 32)}
FAT_MAGICS = {b"\xca\xfe\xba\xbe": 20, b"\xca\xfe\xba\xbf": 32}
CPU = {7: "i386", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64", 0x0200000C: "arm64_32",
       18: "ppc", 0x01000012: "ppc64"}
FILETYPE = {1: "object", 2: "execute", 3: "fvmlib", 4: "core", 5: "preload", 6: "dylib", 7: "dylinker",
            8: "bundle", 9: "dylib_stub", 10: "dsym", 11: "kext_bundle", 12: "fileset"}
LC_CODE_SIGNATURE = 0x1D
LC_ENCRYPTION = {0x21, 0x2C}
LC_DYLIBS = {0x0C: "load", 0x80000018: "weak", 0x8000001F: "reexport", 0x20: "lazy", 0x80000023: "upward"}
LC_RPATH = 0x8000001C
LC_BUILD_VERSION = 0x32
MH_ALLOW_STACK_EXECUTION = 0x20000
MH_PIE = 0x200000
CPU_SUBTYPE_ARM64E = 2


class MachOError(ValueError):
    pass


@dataclass(slots=True)
class Slice:
    offset: int
    arch: str
    filetype: str
    flags: int
    ncmds: int
    dylibs: list[tuple[str, str]] = field(default_factory=list)
    rpaths: list[str] = field(default_factory=list)
    signature: tuple[int, int] | None = None  # (dataoff, datasize) relative to the slice
    encrypted: bool = False
    platform: int | None = None


def kind(header: bytes) -> str | None:
    """'thin', 'fat' or None. Distinguish a Java version word using the first FAT architecture."""
    m = header[:4]
    if m in THIN_MAGICS:
        return "thin"
    if m in FAT_MAGICS and len(header) >= 8:
        count = struct.unpack_from(">I", header, 4)[0]
        if count and (m != b"\xca\xfe\xba\xbe" or count < 45 or (
                len(header) >= 28 and struct.unpack_from(">I", header, 8)[0] in CPU
                and struct.unpack_from(">I", header, 16)[0] >= 8 + count * 20)):
            return "fat"
    return None


def _exact(read: Reader, off: int, size: int) -> bytes:
    data = read(off, size)
    if len(data) != size:
        raise MachOError(f"truncated at offset {off} (wanted {size} bytes, got {len(data)})")
    return data


def _arch(cputype: int, subtype: int) -> str:
    name = CPU.get(cputype, f"cpu_{cputype & 0xFFFFFFFF:#x}")
    return "arm64e" if name == "arm64" and subtype & 0xFFFFFF == CPU_SUBTYPE_ARM64E else name


def fat_slices(read: Reader, file_size: int) -> list[tuple[int, int]]:
    head = _exact(read, 0, 8)
    entry = FAT_MAGICS[head[:4]]
    n = struct.unpack_from(">I", head, 4)[0]
    end = 8 + n * entry
    if not n or end + n * 28 > file_size:
        raise MachOError(f"implausible fat slice count {n}")
    out = []
    fmt = ">II" if entry == 20 else ">QQ"
    for start in range(0, n, 1024):
        count = min(n - start, 1024)
        table = _exact(read, 8 + start * entry, count * entry)
        for i in range(count):
            off, size = struct.unpack_from(fmt, table, i * entry + 8)
            if off < end or size < 28 or off + size > file_size:
                raise MachOError(f"fat slice {start + i} out of bounds ({off}+{size} > {file_size})")
            out.append((off, size))
    # Do not let repeated references multiply work on the same bytes.
    for off, size in sorted(out):
        if off < end:
            raise MachOError("overlapping fat slices")
        end = off + size
    return out


def _cstr(cmd: bytes, off: int) -> str:
    if not 8 <= off < len(cmd):
        raise MachOError("load command string offset out of bounds")
    raw = cmd[off : off + MAX_STR].split(b"\x00", 1)[0]
    return raw.decode("utf-8", "replace")


def _apply(s: Slice, cmd_id: int, cmd: bytes, end: str, slice_size: int) -> None:
    if cmd_id in LC_DYLIBS and len(cmd) >= 12:
        s.dylibs.append((LC_DYLIBS[cmd_id], _cstr(cmd, struct.unpack_from(end + "I", cmd, 8)[0])))
    elif cmd_id == LC_RPATH and len(cmd) >= 12:
        s.rpaths.append(_cstr(cmd, struct.unpack_from(end + "I", cmd, 8)[0]))
    elif cmd_id == LC_CODE_SIGNATURE and len(cmd) >= 16:
        dataoff, datasize = struct.unpack_from(end + "II", cmd, 8)
        if dataoff + datasize > slice_size:
            raise MachOError(f"code signature out of bounds ({dataoff}+{datasize} > {slice_size})")
        s.signature = (dataoff, datasize)
    elif cmd_id in LC_ENCRYPTION and len(cmd) >= 20:
        s.encrypted = s.encrypted or struct.unpack_from(end + "I", cmd, 16)[0] != 0
    elif cmd_id == LC_BUILD_VERSION and len(cmd) >= 12:
        s.platform = struct.unpack_from(end + "I", cmd, 8)[0]


def parse_thin(read: Reader, offset: int, size: int) -> Slice:
    head = _exact(read, offset, 32 if size >= 32 else 28)
    if head[:4] not in THIN_MAGICS:
        raise MachOError("bad Mach-O magic")
    end, hsize = THIN_MAGICS[head[:4]]
    cputype, subtype, ftype, ncmds, sizeofcmds, flags = struct.unpack_from(end + "iiIIII", head, 4)
    if ncmds > MAX_NCMDS or sizeofcmds > min(MAX_CMDS_SIZE, size - hsize):
        raise MachOError(f"implausible load commands (ncmds={ncmds}, sizeofcmds={sizeofcmds})")
    s = Slice(offset, _arch(cputype, subtype), FILETYPE.get(ftype, f"type_{ftype}"), flags, ncmds)
    cmds = _exact(read, offset + hsize, sizeofcmds)
    pos = 0
    for _ in range(ncmds):
        if pos + 8 > len(cmds):
            raise MachOError("load command table truncated")
        cmd_id, cmdsize = struct.unpack_from(end + "II", cmds, pos)
        if cmdsize < 8 or pos + cmdsize > len(cmds):
            raise MachOError(f"bad cmdsize {cmdsize} at load command offset {pos}")
        _apply(s, cmd_id, cmds[pos : pos + cmdsize], end, size)
        pos += cmdsize
    return s


def parse(read: Reader, file_size: int) -> list[Slice]:
    k = kind(_exact(read, 0, min(28, file_size)))
    if k == "thin":
        return [parse_thin(read, 0, file_size)]
    if k == "fat":
        return [parse_thin(read, off, size) for off, size in fat_slices(read, file_size)]
    raise MachOError("not a Mach-O file")
