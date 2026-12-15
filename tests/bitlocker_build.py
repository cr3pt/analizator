# FILE: tests/bitlocker_build.py
"""Builds BitLocker (AES-XTS-128, metadata v2) volumes around a plain filesystem image for tests.

The layout follows what Windows writes and what cryptsetup's test images contain: BitLocker boot
sector, three FVE metadata blocks (64 KiB regions) with CRC-32 and VMK-encrypted validation hash,
relocated original boot sectors. The FVE regions and the relocated copy sit after the end of the
plain filesystem, so the filesystem never overlaps them. The parser itself is checked against
real Windows volumes (tests/test_bitlocker.py::test_cryptsetup_images).
"""
import hashlib
import struct
import uuid
import zlib
from dataclasses import dataclass, field

from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESCCM

from analizator.fs.bitlocker_keys import recovery_key, stretch

SECTOR = 512
REGION = 64 * 1024
HEADER = 16 * SECTOR
FILETIME = 133_000_000_000_000_000  # 2022-06-15
PROT = {"clear": 0x0000, "bek": 0x0200, "recovery": 0x0800, "password": 0x2000}


@dataclass
class Built:
    image: bytes
    volume_guid: str
    ids: dict[str, str] = field(default_factory=dict)  # protector kind -> Identifier
    bek: bytes = b""


def _entry(etype: int, vtype: int, data: bytes) -> bytes:
    return struct.pack("<4H", 8 + len(data), etype, vtype, 1) + data


def _ccm(key: bytes, payload: bytes, n: int) -> bytes:
    nonce = struct.pack("<QI", FILETIME, n)
    ct = AESCCM(key, tag_length=16).encrypt(nonce, payload, None)
    return nonce + ct[-16:] + ct[:-16]


def _key_entry(method: int, key: bytes) -> bytes:
    return _entry(0, 1, struct.pack("<I", method) + key)


def _vmk_entry(kind: str, gid: uuid.UUID, vmk: bytes, secret: str, salt: bytes, ext_key: bytes, n: int) -> bytes:
    head = gid.bytes_le + struct.pack("<Q2xH", FILETIME, PROT[kind])
    payload = _key_entry(0x2000, vmk)
    if kind == "clear":
        clear = hashlib.sha256(b"clear" + salt).digest()
        inner = _key_entry(0x2000, clear) + _entry(0, 5, _ccm(clear, payload, n))
    elif kind == "bek":
        inner = _entry(0, 2, "ExternalKey\0".encode("utf-16-le")) + _entry(0, 5, _ccm(ext_key, payload, n))
    else:
        initial = (hashlib.sha256(hashlib.sha256(secret.encode("utf-16-le")).digest()).digest() if kind == "password"
                   else hashlib.sha256(recovery_key(secret)).digest())
        inner = _entry(0, 3, struct.pack("<I", 0x1000) + salt) + _entry(0, 5, _ccm(stretch(initial, salt), payload, n))
    return _entry(2, 8, head + inner)


def _bek(gid: uuid.UUID, vol: uuid.UUID, key: bytes) -> bytes:
    body = _entry(6, 9, gid.bytes_le + struct.pack("<Q", FILETIME) + _key_entry(0x2000, key)
                  + _entry(0, 2, "ExternalKey\0".encode("utf-16-le")))
    head = struct.pack("<4I", 48 + len(body), 1, 48, 48 + len(body)) + gid.bytes_le + struct.pack("<IHHQ", 1, 0, 0, FILETIME)
    return head + body


def _xts(key: bytes, data: bytes, pos: int) -> bytes:
    return b"".join(Cipher(algorithms.AES(key), modes.XTS((pos // SECTOR + i // SECTOR).to_bytes(16, "little")))
                    .encryptor().update(data[i:i + SECTOR]) for i in range(0, len(data), SECTOR))


def build(plain: bytes, protectors: dict[str, str], description: str = "TEST E: 15/12/2026") -> Built:
    """protectors: kind -> secret (password text, 48-digit recovery key; "" for bek and clear)."""
    vol = uuid.uuid5(uuid.NAMESPACE_OID, "analizator-bitlocker-test")
    end = -(-len(plain) // REGION) * REGION
    fve = (end, end + REGION, end + 2 * REGION)
    hdr_off = end + 3 * REGION
    size = hdr_off + REGION
    vmk, fvek, ext = (hashlib.sha256(t).digest() for t in (b"vmk", b"fvek", b"external"))
    out = Built(b"", str(vol))
    entries = b""
    for n, (kind, secret) in enumerate(protectors.items(), 1):
        gid = uuid.uuid5(vol, kind)
        out.ids[kind] = str(gid)
        entries += _vmk_entry(kind, gid, vmk, secret, hashlib.md5(kind.encode()).digest(), ext, n)
        if kind == "bek":
            out.bek = _bek(gid, vol, ext)
    entries += _entry(3, 5, _ccm(vmk, _key_entry(0x8004, fvek), 99))
    entries += _entry(0xF, 0xF, struct.pack("<2Q", hdr_off, HEADER))
    entries += _entry(7, 2, (description + "\0").encode("utf-16-le"))
    msize = 48 + len(entries)
    real = -(-(64 + msize) // 16) * 16
    meta = struct.pack("<4I", msize, 1, 48, msize) + vol.bytes_le + struct.pack("<IHHQ", 100, 0x8004, 0, FILETIME)
    block = (b"-FVE-FS-" + struct.pack("<4HQ2I3QQ", real >> 4, 2, 4, 4, size, 0, HEADER // SECTOR, *fve, hdr_off)
             + meta + entries)
    block += bytes(real - len(block))
    datum = struct.pack("<6H", 44, 0, 1, 0, 0x2005, 0) + hashlib.sha256(block).digest()
    nested = _ccm(vmk, datum, 100)
    valid = struct.pack("<2HI4H", 8 + 8 + len(nested), 2, zlib.crc32(block), 8 + len(nested), 0, 5, 1) + nested
    boot = bytearray(SECTOR)
    boot[:11] = b"\xeb\x58\x90-FVE-FS-"
    struct.pack_into("<H", boot, 11, SECTOR)
    boot[160:200] = uuid.UUID("4967d63b-2e29-4ad8-8399-f6a339e3d001").bytes_le + struct.pack("<3Q", *fve)
    boot[510:512] = b"\x55\xaa"
    img = bytearray(_xts(fvek, plain + bytes(end - len(plain)), 0))
    img[:HEADER] = bytes(boot) + bytes(HEADER - SECTOR)
    img += bytes(size - end)
    for o in fve:
        img[o:o + len(block) + len(valid)] = block + valid
    img[hdr_off:hdr_off + HEADER] = _xts(fvek, plain[:HEADER], hdr_off)
    out.image = bytes(img)
    return out
