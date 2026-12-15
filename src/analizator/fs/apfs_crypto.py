# FILE: src/analizator/fs/apfs_crypto.py
"""Software-encrypted APFS volumes for the own parser (T-010d5): keybags, unlock, AES-XTS.

Container keybag (nx_keylocker) -> volume unlock records + wrapped VEK; volume keybag -> KEKs
wrapped with PBKDF2-SHA256(password); KEK unwraps the VEK (RFC 3394). Metadata and data are
AES-XTS with 512-byte units, tweak = sector number from the container start (data: the
extent's crypto_id + sector within the extent). Only used after unlock with --legal-basis
(unlock.py); keys stay in the worker's memory. T2/Apple Silicon hardware encryption is not
software encryption: such volumes cannot be read from an image at all.
"""
import hashlib
import struct
from collections.abc import Iterator
from dataclasses import dataclass
from typing import Any

from analizator.fs.apfs_obj import ApfsFormatError, Blocks

SECTOR = 512
T_KEYBAG_CONTAINER, T_KEYBAG_VOLUME = 0x6B657973, 0x72656373  # "syek", "scer"
KB_TAG_VOLUME_KEY, KB_TAG_UNLOCK_RECORDS = 2, 3
KEK_FLAG_AES128 = 0x2
MAX_KEYBAG_BLOCKS = 16
MAX_ITERATIONS = 10_000_000
RECOVERY_UUID = bytes.fromhex("ebc6c064000011aaaa1100306543ecac")


def _cipher() -> tuple[Any, Any, Any]:
    try:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    except ImportError as exc:  # extra `dmg` brings cryptography
        raise ApfsFormatError("encrypted APFS needs the cryptography package (pip install analizator[dmg])") from exc
    return Cipher, algorithms, modes


def _gf_double(t: int) -> int:
    t <<= 1
    return (t ^ 0x87) & ((1 << 128) - 1) if t >> 128 else t


def xts_decrypt(key1: bytes, key2: bytes, data: bytes, sector: int) -> bytes:
    """AES-XTS decryption of whole 512-byte units starting at `sector`."""
    Cipher, algorithms, modes = _cipher()
    out = bytearray()
    if key1 != key2:
        for i in range(0, len(data), SECTOR):
            tweak = (sector + i // SECTOR).to_bytes(16, "little")
            dec = Cipher(algorithms.AES(key1 + key2), modes.XTS(tweak)).decryptor()
            out += dec.update(data[i:i + SECTOR]) + dec.finalize()
        return bytes(out)
    # keybags use one key twice, which `cryptography`'s XTS refuses: XTS by hand over AES-ECB
    enc = Cipher(algorithms.AES(key2), modes.ECB()).encryptor()
    dec = Cipher(algorithms.AES(key1), modes.ECB()).decryptor()
    for i in range(0, len(data), SECTOR):
        t = int.from_bytes(enc.update((sector + i // SECTOR).to_bytes(16, "little")), "little")
        for j in range(i, i + SECTOR, 16):
            x = (int.from_bytes(data[j:j + 16], "little") ^ t).to_bytes(16, "little")
            out += (int.from_bytes(dec.update(x), "little") ^ t).to_bytes(16, "little")
            t = _gf_double(t)
    return bytes(out)


def der(data: bytes) -> Iterator[tuple[int, bytes]]:
    """(tag, value) of a flat sequence of DER-like packed values."""
    pos = 0
    while pos + 2 <= len(data):
        tag, ln = data[pos], data[pos + 1]
        pos += 2
        if ln & 0x80:
            n = ln & 0x7F
            if n > 4 or pos + n > len(data):
                raise ApfsFormatError("keybag: bad packed length")
            ln = int.from_bytes(data[pos:pos + n], "big")
            pos += n
        if pos + ln > len(data):
            raise ApfsFormatError("keybag: packed value out of bounds")
        if tag == 0 and ln == 0:
            return
        yield tag, data[pos:pos + ln]
        pos += ln


@dataclass(frozen=True, slots=True)
class Wrapped:
    uuid: bytes
    flags: int
    key: bytes
    iterations: int
    salt: bytes


def parse_wrapped(blob: bytes) -> Wrapped:
    """KEK/VEK blob: 0x30 { ..., 0xa3 { 0x81 uuid, 0x82 flags, 0x83 key, 0x84 iter, 0x85 salt } }."""
    outer = dict(der(blob))
    inner = dict(der(outer.get(0x30, b"")))
    w = dict(der(inner.get(0xA3, b"")))
    if 0x83 not in w:
        raise ApfsFormatError("keybag: no wrapped key")
    flags = struct.unpack_from("<I", w.get(0x82, b"\0" * 4).ljust(4, b"\0"))[0]
    return Wrapped(w.get(0x81, b""), flags, w[0x83], int.from_bytes(w.get(0x84, b""), "big"), w.get(0x85, b""))


def keybag_entries(blk: Blocks, paddr: int, count: int, uuid: bytes, want_type: int) -> list[tuple[bytes, int, bytes]]:
    """(uuid, tag, data) of a keybag at blocks paddr.. decrypted with uuid as both XTS keys."""
    if not 0 < count <= MAX_KEYBAG_BLOCKS:
        raise ApfsFormatError(f"keybag: implausible size {count} blocks")
    raw = xts_decrypt(uuid, uuid, blk.read(paddr, count), paddr * blk.bs // SECTOR)
    if struct.unpack_from("<I", raw, 24)[0] != want_type:
        raise ApfsFormatError("keybag: wrong key (cannot decrypt) or not a keybag")
    _, nkeys, nbytes = struct.unpack_from("<HHI", raw, 32)
    out, pos, end = [], 48, min(len(raw), 32 + nbytes)
    for _ in range(nkeys):
        if pos + 24 > end:
            break
        euuid, tag, ln = raw[pos:pos + 16], *struct.unpack_from("<HH", raw, pos + 16)
        out.append((euuid, tag, raw[pos + 24:pos + 24 + ln]))
        pos = (pos + 24 + ln + 15) & ~15
    return out


def _unwrap(kek: bytes, wrapped: bytes) -> bytes | None:
    from cryptography.hazmat.primitives.keywrap import InvalidUnwrap, aes_key_unwrap

    try:
        return aes_key_unwrap(kek, wrapped)
    except (InvalidUnwrap, ValueError):
        return None


@dataclass(frozen=True, slots=True)
class VolumeKey:
    key1: bytes
    key2: bytes


def unlock_volume(blk: Blocks, nx_block0: bytes, vol_uuid: bytes, password: str) -> VolumeKey:
    """Password or personal recovery key -> XTS keys of the volume (ApfsFormatError if wrong)."""
    nx_uuid = nx_block0[72:88]
    kb_paddr, kb_count = struct.unpack_from("<QQ", nx_block0, 1296)
    if not kb_paddr:
        raise ApfsFormatError("container has no keybag (hardware-encrypted or not encrypted)")
    entries = keybag_entries(blk, kb_paddr, kb_count, nx_uuid, T_KEYBAG_CONTAINER)
    mine = [(t, d) for u, t, d in entries if u == vol_uuid]
    rec = next((d for t, d in mine if t == KB_TAG_UNLOCK_RECORDS and len(d) >= 16), None)
    vek_blob = next((d for t, d in mine if t == KB_TAG_VOLUME_KEY), None)
    if rec is None or vek_blob is None:
        raise ApfsFormatError("container keybag has no keys for this volume")
    vpaddr, vcount = struct.unpack_from("<QQ", rec)
    vek = parse_wrapped(vek_blob)
    for _, tag, blob in keybag_entries(blk, vpaddr, vcount, vol_uuid, T_KEYBAG_VOLUME):
        if tag != KB_TAG_UNLOCK_RECORDS:
            continue
        kek_w = parse_wrapped(blob)
        if not 0 < kek_w.iterations <= MAX_ITERATIONS:
            continue
        dk = hashlib.pbkdf2_hmac("sha256", password.encode(), kek_w.salt, kek_w.iterations,
                                 16 if kek_w.flags & KEK_FLAG_AES128 else 32)
        kek = _unwrap(dk, kek_w.key)
        if kek is None:
            continue
        key = _unwrap(kek, vek.key)
        if key is None:
            continue
        if vek.flags & KEK_FLAG_AES128 or len(key) == 16:
            return VolumeKey(key[:16], hashlib.sha256(key[:16] + vek.uuid).digest()[:16])
        return VolumeKey(key[:16], key[16:32])
    raise ApfsFormatError("wrong password or recovery key")


class DecryptingBlocks(Blocks):
    """Blocks whose reads are AES-XTS decrypted with the volume key (tweak = sector number)."""

    def __init__(self, blk: Blocks, key: VolumeKey) -> None:
        super().__init__(blk.src, blk.offset, blk.length, blk.bs)
        self.key = key

    def read(self, paddr: int, count: int = 1) -> bytes:
        return xts_decrypt(self.key.key1, self.key.key2, super().read(paddr, count), paddr * self.bs // SECTOR)

    def read_tweak(self, paddr: int, count: int, sector: int) -> bytes:
        """File data: the tweak starts at the extent's crypto_id, not at the physical sector."""
        return xts_decrypt(self.key.key1, self.key.key2, super().read(paddr, count), sector)
