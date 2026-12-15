# FILE: src/analizator/fs/bitlocker_volume.py
"""Decrypted view of an unlocked BitLocker volume (T-058c): an ImageSource for pytsk3.

Same mapping as cryptsetup's BITLK activation: the three FVE metadata regions and the relocated
boot sectors read as zeros, the first `header_size` bytes come from the relocated copy, every
sector is decrypted with the tweak/IV of its physical position (XTS: sector number; CBC: AES of
the byte offset; Elephant diffuser per Linux dm-crypt). Read-only, sector-aligned internally.
"""
import sys
from array import array
from typing import Any

from analizator.contracts.types import ImageInfo
from analizator.fs.bitlocker_keys import VolumeKeys
from analizator.fs.bitlocker_meta import FVE_REGION, BitLockerError, Metadata

MASK = 0xFFFFFFFF


def _rotl(x: int, r: int, m: int) -> int:
    return ((x << r) | (x >> (32 - r))) & m


def diffuser_a_decrypt(d: list[int], m: int = MASK) -> None:
    """In place. Each int is one 32-bit word, or (batch) the same word of many sectors in 64-bit lanes
    with `m` masking the low half of every lane: + ^ and rotations never cross a lane then."""
    n = len(d)
    for _ in range(5):
        i1, i2, i3 = 0, n - 2, n - 5
        while i1 < n - 1:
            d[i1] = (d[i1] + (d[i2] ^ _rotl(d[i3], 9, m))) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1
            if i3 >= n:
                i3 -= n
            d[i1] = (d[i1] + (d[i2] ^ d[i3])) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1
            if i2 >= n:
                i2 -= n
            d[i1] = (d[i1] + (d[i2] ^ _rotl(d[i3], 13, m))) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1
            d[i1] = (d[i1] + (d[i2] ^ d[i3])) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1


def diffuser_b_decrypt(d: list[int], m: int = MASK) -> None:
    n = len(d)
    for _ in range(3):
        i1, i2, i3 = 0, 2, 5
        while i1 < n - 1:
            d[i1] = (d[i1] + (d[i2] ^ d[i3])) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1
            d[i1] = (d[i1] + (d[i2] ^ _rotl(d[i3], 10, m))) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1
            if i2 >= n:
                i2 -= n
            d[i1] = (d[i1] + (d[i2] ^ d[i3])) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1
            if i3 >= n:
                i3 -= n
            d[i1] = (d[i1] + (d[i2] ^ _rotl(d[i3], 25, m))) & m
            i1, i2, i3 = i1 + 1, i2 + 1, i3 + 1


def _lanes(words: array[int], j: int, step: int) -> int:
    return int.from_bytes(array("Q", words[j::step]).tobytes(), "little")


def elephant_decrypt(plain: bytes, sector_keys: bytes, sector: int) -> bytes:
    """Diffuser B, diffuser A and the sector-key XOR for every sector of `plain` at once
    (sector_keys: 32 bytes per sector)."""
    count, n = len(plain) // sector, sector // 4
    words, keys = array("I", plain), array("I", sector_keys)
    if sys.byteorder == "big":
        words.byteswap()
        keys.byteswap()
    lanes = int.from_bytes(b"\xff\xff\xff\xff\0\0\0\0" * count, "little")
    d = [_lanes(words, j, n) for j in range(n)]
    diffuser_b_decrypt(d, lanes)
    diffuser_a_decrypt(d, lanes)
    ks = [_lanes(keys, j, 8) for j in range(8)]
    out = array("I", bytes(len(plain)))
    for j in range(n):
        q = array("Q", (d[j] ^ ks[j % 8]).to_bytes(8 * count, "little"))
        out[j::n] = array("I", q)
    if sys.byteorder == "big":
        out.byteswap()
    return out.tobytes()


class SectorCipher:
    def __init__(self, keys: VolumeKeys, sector: int) -> None:
        from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes

        self._c, self._alg, self._modes = Cipher, algorithms, modes
        self.keys, self.sector = keys, sector
        cbc = keys.cipher != "aes-xts"
        self._ecb = Cipher(algorithms.AES(keys.key), modes.ECB()).encryptor() if cbc else None
        self._tweak = Cipher(algorithms.AES(keys.tweak_key), modes.ECB()).encryptor() if keys.tweak_key else None

    def decrypt(self, raw: bytes, phys: int) -> bytes:
        """Whole sectors `raw` stored from byte offset `phys` of the volume."""
        s = self.sector
        if self.keys.cipher == "aes-xts":
            return b"".join(self._run(self._modes.XTS((phys // s + i // s).to_bytes(16, "little")), raw[i:i + s])
                            for i in range(0, len(raw), s))
        assert self._ecb is not None
        offsets = b"".join((phys + i).to_bytes(16, "little") for i in range(0, len(raw), s))
        ivs = self._ecb.update(offsets)
        plain = b"".join(self._run(self._modes.CBC(ivs[k:k + 16]), raw[i:i + s])
                         for k, i in zip(range(0, len(ivs), 16), range(0, len(raw), s), strict=True))
        if self._tweak is None:
            return plain
        marked = bytearray(offsets)
        marked[15::16] = b"\x80" * (len(offsets) // 16)
        e0, e1 = self._tweak.update(offsets), self._tweak.update(bytes(marked))
        keys = b"".join(e0[k:k + 16] + e1[k:k + 16] for k in range(0, len(e0), 16))
        return elephant_decrypt(plain, keys, s)

    def _run(self, mode: Any, data: bytes) -> bytes:
        d = self._c(self._alg.AES(self.keys.key), mode).decryptor()
        return bytes(d.update(data) + d.finalize())


class BitLockerVolume:
    """ImageSource over the decrypted volume; `src` is the encrypted partition (offsets from 0)."""

    def __init__(self, src: Any, meta: Metadata, keys: VolumeKeys) -> None:
        self._src, self.meta, self.keys = src, meta, keys
        self._size = src.info().size
        self._sector = meta.sector_size
        self._cipher = SectorCipher(keys, meta.sector_size)
        hdr = (meta.header_offset, meta.header_size)
        if hdr[1] % self._sector or hdr[0] % self._sector or hdr[0] + hdr[1] > self._size or hdr[1] > 1 << 30:
            raise BitLockerError("relocated boot sectors outside the volume")
        self._zero = [(o, FVE_REGION) for o in meta.fve_offsets] + [hdr]

    def info(self) -> ImageInfo:
        return ImageInfo("<bitlocker>", self._size, "bitlocker", self._sector)

    def _physical(self, off: int) -> int | None:
        """Physical offset holding logical sector `off`, or None for a zero sector."""
        if off < self.meta.header_size:
            return self.meta.header_offset + off
        if any(o <= off < o + n for o, n in self._zero):
            return None
        return off

    def read_at(self, offset: int, size: int) -> bytes:
        if offset < 0 or size < 0:
            raise ValueError("offset and size must be non-negative")
        end = min(offset + size, self._size)
        if offset >= end:
            return b""
        s = self._sector
        first, last = offset - offset % s, -(-end // s) * s
        out = bytearray()
        pos = first
        while pos < last:
            phys = self._physical(pos)
            run = s
            while pos + run < last and self._contiguous(pos + run, phys, run):
                run += s
            out += self._read_run(phys, run)
            pos += run
        return bytes(out[offset - first:end - first])

    def _contiguous(self, nxt: int, phys: int | None, run: int) -> bool:
        p = self._physical(nxt)
        if phys is None or p is None:
            return phys is None and p is None
        return p == phys + run and (p < self.meta.encrypted_size) == (phys < self.meta.encrypted_size)

    def _read_run(self, phys: int | None, run: int) -> bytes:
        if phys is None:
            return bytes(run)
        raw = self._src.read_at(phys, run)
        if len(raw) < run:
            raw += bytes(run - len(raw))
        if phys >= self.meta.encrypted_size > 0:
            return raw  # beyond the encrypted part of a partially encrypted volume
        return self._cipher.decrypt(raw, phys)

    def close(self) -> None:
        self._src.close()
