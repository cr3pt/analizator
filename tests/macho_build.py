# FILE: tests/macho_build.py
"""Synthetic Mach-O builder for tests: thin 64-bit LE slices, fat wrappers, embedded signatures."""
import plistlib
import struct

ARM64, X86_64 = 0x0100000C, 0x01000007
EXECUTE, DYLIB, OBJECT = 2, 6, 1


def code_directory(ident="com.test.app", team="ABCDE12345", flags=0x10000, version=0x20400,
                   runtime=0) -> bytes:
    size = 96 if version >= 0x20500 else 88
    ident_off, team_off = size, size + len(ident) + 1
    body = bytearray(size)
    struct.pack_into(">IIIIIIIII", body, 0, 0xFADE0C02, 0, version, flags, 0, ident_off, 0, 0, 0)
    body[36:40] = bytes([32, 2, 0, 12])
    if version >= 0x20200:
        struct.pack_into(">I", body, 48, team_off)
    if version >= 0x20500:
        struct.pack_into(">I", body, 88, runtime)
    body += ident.encode() + b"\x00" + team.encode() + b"\x00"
    struct.pack_into(">I", body, 4, len(body))
    return bytes(body)


def entitlements(ents: dict) -> bytes:
    xml = plistlib.dumps(ents)
    return struct.pack(">II", 0xFADE7171, 8 + len(xml)) + xml


def cms(text: bytes = b"") -> bytes:
    return struct.pack(">II", 0xFADE0B01, 8 + len(text)) + text


def superblob(blobs: list[tuple[int, bytes]]) -> bytes:
    off = 12 + 8 * len(blobs)
    index, data = b"", b""
    for slot, blob in blobs:
        index += struct.pack(">II", slot, off + len(data))
        data += blob
    return struct.pack(">III", 0xFADE0CC0, off + len(data), len(blobs)) + index + data


def signature(flags=0x10000, ents: dict | None = None, signer=b"", **cd) -> bytes:
    blobs = [(0, code_directory(flags=flags, **cd))]
    if ents is not None:
        blobs.append((5, entitlements(ents)))
    blobs.append((0x10000, cms(signer)))
    return superblob(blobs)


def lc_str(cmd: int, text: str) -> bytes:
    raw = text.encode() + b"\x00"
    raw += bytes(-(12 + len(raw)) % 8)
    return struct.pack("<III", cmd, 12 + len(raw), 12) + raw


def thin(sig: bytes | None = None, cputype=ARM64, subtype=0, filetype=EXECUTE, flags=0x200000,
         extra: tuple[bytes, ...] = (), encrypted=False) -> bytes:
    cmds = [lc_str(0x0C, "/usr/lib/libSystem.B.dylib"), *extra]
    if encrypted:
        cmds.append(struct.pack("<IIIIII", 0x2C, 24, 0x4000, 0x1000, 1, 0))
    sig_cmd_len = 16 if sig is not None else 0
    sizeofcmds = sum(map(len, cmds)) + sig_cmd_len
    hdr_len = 32
    code = b"\x00" * 64
    dataoff = hdr_len + sizeofcmds + len(code)
    if sig is not None:
        cmds.append(struct.pack("<IIII", 0x1D, 16, dataoff, len(sig)))
    head = struct.pack("<IiiIIIII", 0xFEEDFACF, cputype, subtype, filetype, len(cmds), sizeofcmds, flags, 0)
    return head + b"".join(cmds) + code + (sig or b"")


def fat(*slices: bytes, align=4096) -> bytes:
    out = bytearray(struct.pack(">II", 0xCAFEBABE, len(slices)))
    table, body, off = b"", b"", align
    for s in slices:
        cpu = struct.unpack_from("<i", s, 4)[0]
        table += struct.pack(">iiIII", cpu, 0, off, len(s), 12)
        pad = bytes(-len(s) % align)
        body += s + pad
        off += len(s) + len(pad)
    out += table
    out += bytes(align - len(out))
    return bytes(out + body)
