# FILE: src/analizator/memory/carve_headers.py
"""Executable and hive headers at page starts in physical memory (T-059c): PE (TimeDateStamp +
SizeOfImage = the symbol-server key), ELF (GNU build-id when its note is in the page), Mach-O (LC_UUID,
LC_ID_DYLIB) and registry hive base blocks (regf: name, last written). The identifiers let T-059f match
mapped images with files of the disk image."""
import struct
from collections.abc import Callable, Iterator
from typing import Any

from analizator.contracts.types import Artifact
from analizator.timeutil import from_filetime

MODULE = "memory"
PAGE = 4096
PE_MACHINES = {0x14C: "x86", 0x8664: "x64", 0xAA64: "arm64", 0x1C0: "arm", 0x1C4: "armnt"}
MACHO_CPU = {7: "x86", 0x01000007: "x86_64", 12: "arm", 0x0100000C: "arm64"}
MACHO_TYPES = {1: "object", 2: "execute", 6: "dylib", 7: "dylinker", 8: "bundle", 11: "kext"}
ELF_TYPES = {1: "rel", 2: "exec", 3: "dyn", 4: "core"}


def _pe(p: bytes) -> dict[str, Any] | None:
    e, = struct.unpack_from("<I", p, 0x3C)
    if not 0x40 <= e <= PAGE - 0x78 or p[e:e + 4] != b"PE\0\0":
        return None
    machine, nsec, stamp, _, _, optsize, chars = struct.unpack_from("<HHIIIHH", p, e + 4)
    opt = e + 24
    magic, = struct.unpack_from("<H", p, opt)
    if magic not in (0x10B, 0x20B) or not 0 < nsec <= 96 or optsize < 0x60:
        return None
    image_size, = struct.unpack_from("<I", p, opt + 56)
    subsystem, = struct.unpack_from("<H", p, opt + 68)
    sections = []
    for i in range(min(nsec, 16)):
        at = opt + optsize + 40 * i
        if at + 8 > PAGE:
            break
        sections.append(p[at:at + 8].rstrip(b"\0").decode("ascii", "replace"))
    return {"type": "pe", "machine": PE_MACHINES.get(machine, f"{machine:#x}"), "timestamp": stamp,
            "image_size": image_size, "dll": bool(chars & 0x2000), "pe32_plus": magic == 0x20B,
            "subsystem": subsystem, "sections": sections, "key": f"{stamp:08X}{image_size:x}"}


def _elf(p: bytes) -> dict[str, Any] | None:
    if p[4] not in (1, 2) or p[5] != 1:
        return None
    is64 = p[4] == 2
    etype, machine = struct.unpack_from("<HH", p, 16)
    if etype not in ELF_TYPES:
        return None
    out: dict[str, Any] = {"type": "elf", "elf_type": ELF_TYPES[etype], "machine": machine}
    phoff, = struct.unpack_from("<Q" if is64 else "<I", p, 32 if is64 else 28)
    entsize, num = struct.unpack_from("<HH", p, 54 if is64 else 42)
    for i in range(min(num, 64)):
        at = phoff + i * entsize
        if at + (56 if is64 else 32) > PAGE:
            break
        ptype, = struct.unpack_from("<I", p, at)
        off, = struct.unpack_from("<Q" if is64 else "<I", p, at + (8 if is64 else 4))
        size, = struct.unpack_from("<Q" if is64 else "<I", p, at + (32 if is64 else 16))
        if ptype == 4 and off + size <= PAGE:
            bid = _build_id(p[off:off + size])
            if bid:
                out["build_id"] = bid
    return out


def _build_id(notes: bytes) -> str | None:
    pos = 0
    while pos + 12 <= len(notes):
        namesz, descsz, ntype = struct.unpack_from("<III", notes, pos)
        desc = pos + 12 + ((namesz + 3) & ~3)
        if notes[pos + 12:pos + 12 + namesz] == b"GNU\0" and ntype == 3 and desc + descsz <= len(notes):
            return notes[desc:desc + descsz].hex()
        if desc + descsz > len(notes):
            return None
        pos = desc + ((descsz + 3) & ~3)
    return None


def _macho(p: bytes) -> dict[str, Any] | None:
    cpu, _, ftype, ncmds, _ = struct.unpack_from("<IIIII", p, 4)
    if ftype not in MACHO_TYPES or not 0 < ncmds <= 512:
        return None
    out: dict[str, Any] = {"type": "macho", "cpu": MACHO_CPU.get(cpu, f"{cpu:#x}"), "file_type": MACHO_TYPES[ftype]}
    pos = 32
    for _ in range(ncmds):
        if pos + 8 > PAGE:
            break
        cmd, size = struct.unpack_from("<II", p, pos)
        if size < 8:
            break
        if cmd == 0x1B and pos + 24 <= PAGE:
            out["uuid"] = p[pos + 8:pos + 24].hex().upper()
        elif cmd == 0xD and pos + size <= PAGE:
            name_off, = struct.unpack_from("<I", p, pos + 8)
            out["dylib_name"] = p[pos + name_off:pos + size].split(b"\0")[0].decode("utf-8", "replace")[:512]
        pos += size
    return out


def _regf(p: bytes) -> dict[str, Any] | None:
    seq1, seq2, written = struct.unpack_from("<IIQ", p, 4)
    name = p[0x30:0x30 + 64].decode("utf-16-le", "replace").split("\0")[0]
    return {"type": "registry_hive", "name": name, "sequence": [seq1, seq2], "dirty": seq1 != seq2,
            "_ts": from_filetime(written) if written else None}


PARSERS: tuple[tuple[bytes, Callable[[bytes], dict[str, Any] | None]], ...] = (
    (b"MZ", _pe), (b"\x7fELF", _elf), (b"\xcf\xfa\xed\xfe", _macho), (b"\xce\xfa\xed\xfe", _macho),
    (b"regf", _regf))


def headers(phys: int, buf: bytes, is_new: Callable[[int], bool]) -> Iterator[Artifact]:
    first = -phys % PAGE
    for at in range(first, len(buf) - PAGE + 1, PAGE):
        page = buf[at:at + PAGE]
        for magic, parse in PARSERS:
            if page.startswith(magic) and is_new(at):
                try:
                    found = parse(page)
                except (struct.error, IndexError, ValueError):
                    found = None
                if found:
                    ts = found.pop("_ts", None)
                    kind = "memory_hive" if found["type"] == "registry_hive" else "memory_image"
                    yield Artifact(MODULE, kind, "", ts, {"severity": "info", "phys": phys + at, **found})
                break
