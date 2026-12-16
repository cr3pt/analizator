# FILE: src/analizator/fs/bitlocker_meta.py
"""BitLocker (BDE) metadata without keys (T-058a): volume header, FVE metadata blocks, protectors.

Layout per libbde's format documentation and cryptsetup's lib/bitlk: the volume header names three
copies of the FVE metadata block; the first copy whose CRC-32 validation matches is used. Entries are
(size, type, value type, version) records; VMK entries (protectors) carry the Identifier GUID shown by
`manage-bde -protectors -get` and in the Microsoft account next to the recovery key.
Everything here is parsed from hostile input: sizes are bounded, nothing is trusted.
"""
import struct
import uuid
import zlib
from dataclasses import dataclass, field
from typing import Any

FVE_SIG = b"-FVE-FS-"
TOGO_SIG = b"MSWIN4.1"
BOOT_V2 = b"\xeb\x58\x90"
BOOT_VISTA = b"\xeb\x52\x90"
FVE_REGION = 64 * 1024
BLOCK_HEADER, META_HEADER = 64, 48
ENTRY_HEADER, VMK_HEADER = 8, 28
NONCE, TAG = 12, 16
GUID_NORMAL = uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001")
GUID_EOW = uuid.UUID("92a84d3b-dd80-4d0e-9e4e-b1e3284eaed8")  # encrypt-on-write ("used space only")

E_PROPERTY, E_VMK, E_FVEK, E_DESCRIPTION, E_VOLUME_HEADER = 0x0000, 0x0002, 0x0003, 0x0007, 0x000F
V_KEY, V_STRING, V_STRETCH, V_CCM, V_VMK, V_OFFSET_SIZE = 0x0001, 0x0002, 0x0003, 0x0005, 0x0008, 0x000F

PROTECTORS = {0x0000: "clear key", 0x0100: "TPM", 0x0200: "startup key", 0x0500: "TPM and PIN",
              0x0800: "recovery password", 0x1000: "smart card", 0x2000: "password"}
METHODS = {0x8000: ("aes-cbc-elephant", 128), 0x8001: ("aes-cbc-elephant", 256),
           0x8002: ("aes-cbc", 128), 0x8003: ("aes-cbc", 256),
           0x8004: ("aes-xts", 128), 0x8005: ("aes-xts", 256)}
FILETIME_EPOCH = 116444736000000000


class BitLockerError(ValueError):
    pass


@dataclass(frozen=True, slots=True)
class Ccm:
    """AES-CCM wrapped key: nonce, MAC tag, ciphertext."""
    nonce: bytes
    tag: bytes
    data: bytes


@dataclass(slots=True)
class Protector:
    guid: str
    kind: str
    code: int
    modified_ns: int | None
    description: str = ""
    salt: bytes = b""
    wrapped: Ccm | None = None
    clear_key: bytes = b""


@dataclass(slots=True)
class Metadata:
    togo: bool
    sector_size: int
    volume_guid: str
    method: int
    cipher: str
    key_bits: int
    created_ns: int | None
    description: str
    encrypted_size: int
    state: tuple[int, int]
    fve_offsets: tuple[int, int, int]
    header_offset: int
    header_size: int
    fvek: Ccm | None
    validation: Ccm | None
    fve_sha256: bytes
    eow: bool
    protectors: list[Protector] = field(default_factory=list)
    crc_ok: bool = True

    def info(self) -> dict[str, Any]:
        """Report form: no salts, nonces or wrapped keys."""
        return {"to_go": self.togo, "volume_guid": self.volume_guid, "cipher": self.cipher,
                "key_bits": self.key_bits, "created_ns": self.created_ns, "description": self.description,
                "sector_size": self.sector_size, "encrypted_size": self.encrypted_size,
                "state": list(self.state), "used_space_only": self.eow, "metadata_crc_ok": self.crc_ok,
                "protectors": [{"identifier": p.guid, "type": p.kind, "modified_ns": p.modified_ns,
                                "description": p.description} for p in self.protectors]}


def guid(b: bytes) -> str:
    return str(uuid.UUID(bytes_le=bytes(b[:16])))


def filetime_ns(v: int) -> int | None:
    return (v - FILETIME_EPOCH) * 100 if v > FILETIME_EPOCH else None


def utf16(b: bytes) -> str:
    return b.decode("utf-16-le", "replace").rstrip("\0")[:512]


def kind(head: bytes) -> str | None:
    """'bitlocker', 'bitlocker-togo', 'bitlocker-vista' or None from the first 512 bytes."""
    if len(head) < 512:
        return None
    if head[3:11] == FVE_SIG:
        return "bitlocker-vista" if head[:3] == BOOT_VISTA else "bitlocker"
    if head[3:11] == TOGO_SIG and uuid.UUID(bytes_le=head[424:440]) in (GUID_NORMAL, GUID_EOW):
        return "bitlocker-togo"
    return None


def entries(buf: bytes, start: int, end: int) -> list[tuple[int, int, int, bytes]]:
    """(entry type, value type, offset of data, data) records in buf[start:end]."""
    out = []
    while end - start >= ENTRY_HEADER:
        size, etype, vtype, _ver = struct.unpack_from("<4H", buf, start)
        if size == 0:
            break
        if size < ENTRY_HEADER or size > end - start:
            raise BitLockerError(f"metadata entry at {start}: bad size {size}")
        out.append((etype, vtype, start + ENTRY_HEADER, bytes(buf[start + ENTRY_HEADER:start + size])))
        start += size
    return out


def ccm(data: bytes) -> Ccm:
    if len(data) < NONCE + TAG + 1:
        raise BitLockerError("AES-CCM entry too short")
    return Ccm(data[:NONCE], data[NONCE:NONCE + TAG], data[NONCE + TAG:])


def _protector(buf: bytes, off: int, data: bytes) -> Protector:
    if len(data) < VMK_HEADER:
        raise BitLockerError("VMK entry too short")
    modified, code = struct.unpack_from("<Q2xH", data, 16)
    p = Protector(guid(data), PROTECTORS.get(code, f"unknown 0x{code:04x}"), code, filetime_ns(modified))
    for _etype, vtype, _o, d in entries(buf, off + VMK_HEADER, off + len(data)):
        if vtype == V_STRETCH and len(d) >= 20:
            p.salt = d[4:20]
        elif vtype == V_CCM:
            p.wrapped = ccm(d)
        elif vtype == V_KEY and len(d) > 4:
            p.clear_key = d[4:]
        elif vtype == V_STRING and not p.description:
            p.description = utf16(d)
    return p


def _block(src: Any, off: int) -> tuple[bytes, bytes, bool] | None:
    """(FVE block, validation, CRC-32 matches) of a copy with a sane header, else None."""
    head = src.read_at(off, BLOCK_HEADER)
    if len(head) < BLOCK_HEADER or head[:8] != FVE_SIG:
        return None
    size, version = struct.unpack_from("<2H", head, 8)
    real = size << 4
    if version != 2 or not BLOCK_HEADER + META_HEADER <= real <= FVE_REGION:
        return None
    block = src.read_at(off, real + 512)
    if len(block) < real + 8:
        return None
    _vsize, _vver, crc = struct.unpack_from("<2HI", block, real)
    # Windows 7 To Go volumes in the wild do not match cryptsetup's CRC-32: kept, but flagged
    return block[:real], block[real:real + 512], zlib.crc32(block[:real]) == crc


def read(src: Any) -> Metadata:
    head = src.read_at(0, 512)
    k = kind(head)
    if k is None:
        raise BitLockerError("not a BitLocker volume")
    if k == "bitlocker-vista":
        raise BitLockerError("BitLocker from Windows Vista (metadata version 1) is not supported")
    togo = k == "bitlocker-togo"
    base = 424 if togo else 160
    gtype = uuid.UUID(bytes_le=head[base:base + 16])
    offsets = struct.unpack_from("<3Q", head, base + 16)
    sector = struct.unpack_from("<H", head, 11)[0] or 512
    if sector not in (512, 4096):
        raise BitLockerError(f"unsupported sector size {sector}")
    from analizator.imageio.ewf import EwfReadError

    selected = None
    failure: OSError | EwfReadError | None = None
    for offset in offsets:
        try:
            copy = _block(src, offset)
        except (OSError, EwfReadError) as exc:
            if failure is None:
                failure = exc
            continue
        if copy is None:
            continue
        if copy[2]:
            selected = copy
            break
        if selected is None:
            selected = copy
    # Keep the existing To Go fallback only if all reads completed.
    if failure is not None and (selected is None or not selected[2]):
        raise failure
    if selected is None:
        raise BitLockerError("no readable FVE metadata block")
    block, valid, crc_ok = selected
    m = _parse(block, valid, togo, sector, gtype == GUID_EOW)
    m.crc_ok = crc_ok
    return m


def _parse(block: bytes, valid: bytes, togo: bool, sector: int, eow: bool) -> Metadata:
    import hashlib

    cur, nxt, enc_size, hdr_sectors = struct.unpack_from("<2HQ4xI", block, 12)
    fve = struct.unpack_from("<3Q", block, 32)
    hdr_off = struct.unpack_from("<Q", block, 56)[0]
    msize = struct.unpack_from("<I", block, 64)[0]
    method, created = struct.unpack_from("<H2xQ", block, 100)
    if not META_HEADER < msize <= len(block) - BLOCK_HEADER:
        raise BitLockerError(f"bad metadata size {msize}")
    cipher, bits = METHODS.get(method, (f"unknown 0x{method:04x}", 0))
    m = Metadata(togo, sector, guid(block[80:96]), method, cipher, bits, filetime_ns(created), "", enc_size,
                 (cur, nxt), fve, hdr_off, hdr_sectors * sector, None, None, hashlib.sha256(block).digest(), eow)
    start = BLOCK_HEADER + META_HEADER
    for etype, vtype, off, data in entries(block, start, BLOCK_HEADER + msize):
        if etype == E_VMK and vtype == V_VMK:
            m.protectors.append(_protector(block, off, data))
        elif etype == E_FVEK and vtype == V_CCM and m.fvek is None:
            m.fvek = ccm(data)
        elif etype == E_VOLUME_HEADER and vtype == V_OFFSET_SIZE and len(data) >= 16:
            m.header_offset, m.header_size = struct.unpack_from("<2Q", data)
        elif etype == E_DESCRIPTION and vtype == V_STRING and not m.description:
            m.description = utf16(data)
    if len(valid) >= 8 + 8 + NONCE + TAG + 1:
        vsize, nsize, _role, ntype = struct.unpack_from("<H6x3H", valid)
        if ntype == V_CCM and 8 + NONCE + TAG < nsize <= min(vsize, len(valid)) - 8:
            m.validation = ccm(valid[16:8 + nsize])
    return m
